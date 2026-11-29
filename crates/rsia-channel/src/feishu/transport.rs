//! The Feishu HTTP seam and its `reqwest` implementation (spec 110 §3.6).
//!
//! Every platform call goes through [`FeishuHttp`]. Tests script that trait;
//! production wires [`ReqwestHttp`]. A non-2xx platform response is a value,
//! not an error, because the failure table classifies on status and body
//! together.

use std::collections::BTreeMap;
use std::time::Duration;

use rsia_extension::SeamFuture;
use serde_json::Value;

use crate::ChannelError;

/// The request deadline for every platform call.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// One platform response, body already parsed as JSON.
///
/// Header keys are lowercase. A body that is not JSON is kept as
/// [`Value::String`] so classification can still see the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

/// The narrow HTTP surface the Feishu API needs.
pub trait FeishuHttp: Send + Sync {
    /// Perform a GET, optionally with a bearer token.
    fn get<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>>;

    /// Perform a POST with a JSON body, optionally with a bearer token.
    fn post_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>>;

    /// Perform a PATCH with a JSON body, optionally with a bearer token.
    fn patch_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>>;

    /// Perform a DELETE, optionally with a bearer token.
    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>>;
}

/// The production [`FeishuHttp`] backed by `reqwest`.
pub struct ReqwestHttp {
    client: reqwest::Client,
}

impl ReqwestHttp {
    /// Build the client with the platform request deadline.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Transport`] when the TLS backend cannot be
    /// initialized.
    pub fn new() -> Result<Self, ChannelError> {
        reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map(|client| Self { client })
            .map_err(|_| ChannelError::Transport("cannot build the HTTP client".into()))
    }

    async fn execute(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<HttpResponse, ChannelError> {
        let response = builder
            .send()
            .await
            .map_err(|_| ChannelError::Transport("transport failure".into()))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_string(), value.to_string()))
            })
            .collect();
        let text = response
            .text()
            .await
            .map_err(|_| ChannelError::Transport("response body failure".into()))?;
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    /// Attach one JSON body to `builder` and execute it.
    async fn send_json(
        &self,
        builder: reqwest::RequestBuilder,
        body: &Value,
    ) -> Result<HttpResponse, ChannelError> {
        let body = serde_json::to_vec(body)
            .map_err(|_| ChannelError::Protocol("cannot serialize the request body".into()))?;
        let builder = builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute(builder).await
    }
}

impl Default for ReqwestHttp {
    fn default() -> Self {
        // A client build failure means TLS cannot initialize, which no runtime
        // configuration can repair; the listener anyway reports transport
        // failures at the first call.
        Self {
            client: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .build()
                .expect("rustls initialization succeeds for a default client"),
        }
    }
}

impl FeishuHttp for ReqwestHttp {
    fn get<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move {
            let mut builder = self.client.get(url);
            if let Some(token) = bearer {
                builder = builder.bearer_auth(token);
            }
            self.execute(builder).await
        })
    }

    fn post_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move {
            let mut builder = self.client.post(url);
            if let Some(token) = bearer {
                builder = builder.bearer_auth(token);
            }
            self.send_json(builder, body).await
        })
    }

    fn patch_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move {
            let mut builder = self.client.patch(url);
            if let Some(token) = bearer {
                builder = builder.bearer_auth(token);
            }
            self.send_json(builder, body).await
        })
    }

    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move {
            let mut builder = self.client.delete(url);
            if let Some(token) = bearer {
                builder = builder.bearer_auth(token);
            }
            self.execute(builder).await
        })
    }
}
