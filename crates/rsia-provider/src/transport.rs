//! The HTTP seam, so the adapter can be tested without a socket.

use std::pin::Pin;

use bytes::Bytes;
use futures_util::Stream;
use rsia_extension::SeamFuture;

/// One outbound request. The body is already serialized JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Always `"POST"` in v1.
    pub method: &'static str,
    /// The absolute URL.
    pub url: String,
    /// Request headers, in the order they were built.
    pub headers: Vec<(String, String)>,
    /// The serialized body.
    pub body: Vec<u8>,
}

/// A streamed response body.
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, TransportError>> + Send>>;

/// A response whose body has not been read.
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// The body stream.
    pub body: ByteStream,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

/// A transport failure with no URL, body, or credential in its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    /// A short, fixed description.
    pub message: String,
}

/// One HTTP exchange.
pub trait Transport: Send + Sync {
    /// Send one request and return the response head plus a body stream.
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> SeamFuture<'a, Result<HttpResponse, TransportError>>;
}
