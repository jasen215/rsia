//! Generic OAuth client primitives shared by provider login and MCP OAuth.

pub mod callback;
pub mod client;
pub mod login;
pub mod manager;
pub mod pkce;
pub mod tokens;
pub mod transport;

pub use callback::{CallbackError, CallbackListener, bind_loopback, wait_for_code};
pub use client::{RefreshError, refresh_tokens, revoke_token};
pub use login::{
    DEVICE_POLL_MAX, DEVICE_POLL_MIN, LOGIN_TIMEOUT, LoginError, LoginFlow, LoginPrompter, login,
};
pub use manager::OAuthTokenManager;
pub use pkce::{AuthorizeParams, Pkce, RandomFailure, authorize_url, pkce_pair, random_state};
pub use tokens::{OAuthTokens, REFRESH_SKEW_MS, TOKEN_PREFIX, TokenError, is_token_bundle};
pub use transport::{
    MAX_OAUTH_RESPONSE_BYTES, OAuthClock, ReqwestTokenTransport, SystemOAuthClock, TokenResponse,
    TokenTransport,
};

/// Why one OAuth step failed. Every variant is a category, never a response
/// body or an `error_description`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthError {
    /// Protected-resource or authorization-server metadata was unusable.
    Discovery,
    /// Dynamic client registration failed or is unsupported.
    Registration,
    /// The server rejected a registration or token request.
    Rejected,
    /// The request could not reach the server or timed out.
    Transport,
    /// A response was malformed or a token had an invalid shape.
    Protocol,
    /// A response body exceeded the metadata byte cap.
    TooLarge,
    /// No response arrived within the deadline.
    Timeout,
}

impl OAuthError {
    /// The stable log label for this failure.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Registration => "registration",
            Self::Rejected => "rejected",
            Self::Transport => "transport",
            Self::Protocol => "protocol",
            Self::TooLarge => "too_large",
            Self::Timeout => "timeout",
        }
    }
}
