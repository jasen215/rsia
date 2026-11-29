//! The Telegram HTTP seam and its `reqwest` implementation.

use std::time::Duration;

use rsia_extension::SeamFuture;
use serde_json::Value;

use crate::ChannelError;

/// The request deadline for every Bot API call.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// One platform response, body already parsed as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramResponse {
    pub status: u16,
    pub body: Value,
}

/// The narrow HTTP surface the Telegram API needs.
pub trait TelegramHttp: Send + Sync {
    /// Perform a POST with a JSON body.
    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a Value,
        timeout: Duration,
    ) -> SeamFuture<'a, Result<TelegramResponse, ChannelError>>;
}

/// The production [`TelegramHttp`] backed by `reqwest`.
pub struct ReqwestTelegramHttp {
    client: reqwest::Client,
}

impl ReqwestTelegramHttp {
    /// Build the client with the platform request deadline.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Config`] for an invalid proxy URL and
    /// [`ChannelError::Transport`] when the client cannot be built.
    pub fn new(proxy: Option<&str>) -> Result<Self, ChannelError> {
        let mut builder = reqwest::Client::builder().timeout(REQUEST_TIMEOUT);
        if let Some(proxy) = proxy {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy)
                    .map_err(|_| ChannelError::Config("proxy is not a valid URL".into()))?,
            );
        }
        builder
            .build()
            .map(|client| Self { client })
            .map_err(|_| ChannelError::Transport("cannot build the HTTP client".into()))
    }
}

impl TelegramHttp for ReqwestTelegramHttp {
    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a Value,
        timeout: Duration,
    ) -> SeamFuture<'a, Result<TelegramResponse, ChannelError>> {
        Box::pin(async move {
            let payload = serde_json::to_vec(body)
                .map_err(|_| ChannelError::Protocol("cannot serialize the request body".into()))?;
            let response = self
                .client
                .post(url)
                .timeout(timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload)
                .send()
                .await
                // The reqwest error carries the URL, and the URL carries the
                // bot token, so the detail is replaced rather than propagated.
                .map_err(|_| ChannelError::Transport("transport failure".into()))?;
            let status = response.status().as_u16();
            let text = response
                .text()
                .await
                .map_err(|_| ChannelError::Transport("response body failure".into()))?;
            let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
            Ok(TelegramResponse { status, body })
        })
    }
}
