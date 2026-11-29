//! The real HTTP transport.

use futures_util::StreamExt;
use rsia_extension::SeamFuture;

use crate::transport::{ByteStream, HttpRequest, HttpResponse, Transport, TransportError};

/// A `reqwest` client with rustls and streaming enabled.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Build the client. Failing to build is a transport failure.
    ///
    /// # Errors
    ///
    /// Returns a fixed-message error when TLS cannot be initialized.
    pub fn new() -> Result<Self, TransportError> {
        reqwest::Client::builder()
            .build()
            .map(|client| Self { client })
            .map_err(|_| TransportError {
                message: "cannot build the HTTP client".into(),
            })
    }
}

impl Transport for ReqwestTransport {
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> SeamFuture<'a, Result<HttpResponse, TransportError>> {
        Box::pin(async move {
            let mut builder = self.client.request(
                reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                    TransportError {
                        message: "invalid HTTP method".into(),
                    }
                })?,
                &request.url,
            );
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            let response = builder
                .body(request.body)
                .send()
                .await
                .map_err(|_| TransportError {
                    message: "transport failure".into(),
                })?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            let stream = response.bytes_stream().map(|item| {
                item.map_err(|_| TransportError {
                    message: "body stream failure".into(),
                })
            });
            let body: ByteStream = Box::pin(stream);
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}
