//! The interactive login flows: authorization code with PKCE, and device code.
//!
//! Both flows are public clients: no client secret, no discovery, no dynamic
//! registration. The authorization-code flow binds a loopback listener and
//! validates `state` exactly once inside [`super::callback`]; the device flow
//! polls the configured device endpoint and honours the server's own error
//! codes. Both return tokens or one opaque error category, never both.

use std::time::Duration;

use rsia_core::config::ProviderOAuthConfig;

use super::callback::{CallbackError, bind_loopback, wait_for_code};
use super::client::{
    error_code, exchange_code, form, optional_u64, parse_token_response, require_success, required,
    required_u64,
};
use super::pkce::{AuthorizeParams, authorize_url, pkce_pair, random_state};
use super::{OAuthClock, OAuthError, OAuthTokens, TokenTransport};

/// Bounds the two blocking waits of an interactive login: the loopback
/// callback wait of the authorization-code flow, and the device polling loop
/// (whose deadline is `min(expires_in, timeout)`). The token exchange request
/// and the device authorization POST are not bounded by it.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

/// The shortest device polling interval.
pub const DEVICE_POLL_MIN: Duration = Duration::from_secs(1);

/// The longest device polling interval, including after a `slow_down`.
pub const DEVICE_POLL_MAX: Duration = Duration::from_secs(60);

/// The default device polling interval when the server omits one.
const DEVICE_POLL_DEFAULT: u64 = 5;

/// The interval increase a `slow_down` asks for.
const DEVICE_POLL_STEP: u64 = 5;

/// The grant type a device token poll sends.
const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Which interactive flow to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFlow {
    /// Open an authorization URL and receive a code on the loopback callback.
    AuthorizationCode,
    /// Show a user code and poll the device endpoint until the user approves.
    Device,
}

/// What the login tells the user: a URL to open, or a code to enter.
pub trait LoginPrompter: Send + Sync {
    /// Show the authorization URL the user must open.
    fn authorization_url(&self, url: &str);

    /// Show the user code, the URI to visit, and how long the code is valid.
    fn device_code(&self, user_code: &str, verification_uri: &str, expires_in: Duration);
}

/// Why a login did not produce tokens. Every variant is a fixed category; no
/// token, response body, or `error_description` is ever carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    /// The flow is not configured, for example a device login without an
    /// endpoint.
    Unsupported,
    /// A request could not reach the server.
    Transport,
    /// The server rejected the request.
    Rejected,
    /// A response was malformed.
    Protocol,
    /// The login or the device code expired.
    Timeout,
    /// The user or the server denied the login.
    Denied,
    /// Random material could not be generated.
    Random,
    /// An OAuth primitive failed.
    OAuth(OAuthError),
    /// The loopback callback failed.
    Callback(CallbackError),
}

impl LoginError {
    /// The stable log label for this failure.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Transport => "transport",
            Self::Rejected => "rejected",
            Self::Protocol => "protocol",
            Self::Timeout => "timeout",
            Self::Denied => "denied",
            Self::Random => "random",
            Self::OAuth(error) => error.as_str(),
            Self::Callback(_) => "callback",
        }
    }
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for LoginError {}

/// Run one interactive login and return the tokens it produced.
///
/// # Errors
///
/// Returns [`LoginError::Unsupported`] for a device login with no configured
/// device authorization endpoint, before any network request; otherwise one
/// of the fixed categories, with no partial state to roll back.
pub async fn login(
    oauth: &ProviderOAuthConfig,
    flow: LoginFlow,
    prompter: &dyn LoginPrompter,
    transport: &dyn TokenTransport,
    clock: &dyn OAuthClock,
    timeout: Duration,
) -> Result<OAuthTokens, LoginError> {
    match flow {
        LoginFlow::AuthorizationCode => {
            authorization_code(oauth, prompter, transport, clock, timeout).await
        }
        LoginFlow::Device => device(oauth, prompter, transport, clock, timeout).await,
    }
}

/// The authorization-code flow with PKCE and the loopback callback.
async fn authorization_code(
    oauth: &ProviderOAuthConfig,
    prompter: &dyn LoginPrompter,
    transport: &dyn TokenTransport,
    clock: &dyn OAuthClock,
    timeout: Duration,
) -> Result<OAuthTokens, LoginError> {
    let pkce = pkce_pair().map_err(|_| LoginError::Random)?;
    let state = random_state().map_err(|_| LoginError::Random)?;
    let listener = bind_loopback().await.map_err(LoginError::Callback)?;
    let redirect_uri = listener.redirect_uri().to_owned();
    let scope = scope(oauth);
    let url = authorize_url(
        &oauth.authorization_url,
        &AuthorizeParams {
            client_id: &oauth.client_id,
            redirect_uri: &redirect_uri,
            state: &state,
            code_challenge: &pkce.challenge,
            resource: None,
            scope: scope.as_deref(),
        },
    )
    .map_err(LoginError::OAuth)?;
    prompter.authorization_url(&url);
    let code = wait_for_code(listener, &state, timeout)
        .await
        .map_err(LoginError::Callback)?;
    exchange_code(
        oauth,
        &code,
        &redirect_uri,
        &pkce.verifier,
        transport,
        clock,
    )
    .await
}

/// The device flow: authorize, prompt, then poll until the user approves.
async fn device(
    oauth: &ProviderOAuthConfig,
    prompter: &dyn LoginPrompter,
    transport: &dyn TokenTransport,
    clock: &dyn OAuthClock,
    timeout: Duration,
) -> Result<OAuthTokens, LoginError> {
    let endpoint = oauth
        .device_authorization_url
        .as_ref()
        .ok_or(LoginError::Unsupported)?;
    let scope = scope(oauth);
    let mut authorization_fields = vec![("client_id", oauth.client_id.as_str())];
    if let Some(scope) = scope.as_deref() {
        authorization_fields.push(("scope", scope));
    }
    let authorization_fields = form(&authorization_fields);
    let response = transport
        .post_form(endpoint, &authorization_fields)
        .await
        .map_err(|_| LoginError::Transport)?;
    require_success(&response)?;
    let body: serde_json::Value =
        serde_json::from_slice(&response.body).map_err(|_| LoginError::Protocol)?;
    let device_code = required(&body, "device_code")?;
    let user_code = required(&body, "user_code")?;
    let verification_uri = required(&body, "verification_uri")?;
    let expires_in = required_u64(&body, "expires_in")?;
    let mut interval = optional_u64(&body, "interval")?
        .unwrap_or(DEVICE_POLL_DEFAULT)
        .clamp(DEVICE_POLL_MIN.as_secs(), DEVICE_POLL_MAX.as_secs());
    prompter.device_code(
        &user_code,
        &verification_uri,
        Duration::from_secs(expires_in),
    );
    // The deadline follows real elapsed time (`tokio::time::Instant`), so a
    // paused test clock advances it; `OAuthClock` only stamps `expires_at`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(expires_in).min(timeout);
    let mut wait = Duration::from_secs(interval);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(LoginError::Timeout);
        }
        // Never sleep past the deadline, and refuse to poll once it has
        // passed, so a token returned late is not accepted.
        tokio::time::sleep(wait.min(deadline.saturating_duration_since(now))).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(LoginError::Timeout);
        }
        let fields = form(&[
            ("grant_type", DEVICE_GRANT_TYPE),
            ("device_code", device_code.as_str()),
            ("client_id", oauth.client_id.as_str()),
        ]);
        let response = transport
            .post_form(&oauth.token_url, &fields)
            .await
            .map_err(|_| LoginError::Transport)?;
        if response.is_success() {
            return parse_token_response(&response, clock);
        }
        match error_code(&response)?.as_str() {
            "authorization_pending" => {}
            "slow_down" => {
                interval = (interval + DEVICE_POLL_STEP).min(DEVICE_POLL_MAX.as_secs());
                wait = Duration::from_secs(interval);
            }
            "access_denied" => return Err(LoginError::Denied),
            "expired_token" => return Err(LoginError::Timeout),
            _ => return Err(LoginError::Rejected),
        }
    }
}

/// The space-joined scope list, or `None` when no scope is configured.
fn scope(oauth: &ProviderOAuthConfig) -> Option<String> {
    if oauth.scopes.is_empty() {
        None
    } else {
        Some(oauth.scopes.join(" "))
    }
}
