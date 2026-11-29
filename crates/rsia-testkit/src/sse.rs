//! A scripted [`Transport`] for adapter tests: no socket, exact bytes.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use rsia_extension::SeamFuture;
use rsia_provider::transport::{ByteStream, HttpRequest, HttpResponse, Transport, TransportError};

/// One scripted body chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptedChunk {
    /// Emit these bytes.
    Bytes(Vec<u8>),
    /// Wait, then continue with the next chunk without emitting bytes.
    Delay(Duration),
    /// Fail the body stream.
    Error(String),
    /// Keep the stream open forever.
    Pending,
}

/// One scripted response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptedResponse {
    /// HTTP status.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Body chunks, in order.
    pub chunks: Vec<ScriptedChunk>,
    /// Delay before the first chunk.
    pub delay: Option<Duration>,
}

impl ScriptedResponse {
    /// A `text/event-stream` response.
    #[must_use]
    pub fn sse(status: u16, chunks: Vec<ScriptedChunk>) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "text/event-stream".into())],
            chunks,
            delay: None,
        }
    }

    /// A JSON response.
    #[must_use]
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            chunks: vec![ScriptedChunk::Bytes(body.into().into_bytes())],
            delay: None,
        }
    }

    /// Add a delay before the first chunk.
    #[must_use]
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// Add one header.
    #[must_use]
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Default)]
struct State {
    responses: VecDeque<ScriptedResponse>,
    requests: Vec<HttpRequest>,
}

/// A transport that pops one scripted response per call.
#[derive(Default)]
pub struct ScriptedTransport {
    state: Mutex<State>,
}

impl ScriptedTransport {
    /// A transport with the given responses.
    #[must_use]
    pub fn new(responses: Vec<ScriptedResponse>) -> Self {
        Self {
            state: Mutex::new(State {
                responses: responses.into(),
                requests: Vec::new(),
            }),
        }
    }

    /// Queue one more response.
    pub fn push(&self, response: ScriptedResponse) {
        self.state
            .lock()
            .expect("scripted transport lock")
            .responses
            .push_back(response);
    }

    /// How many requests were sent.
    #[must_use]
    pub fn request_count(&self) -> usize {
        self.state
            .lock()
            .expect("scripted transport lock")
            .requests
            .len()
    }

    /// Every request sent, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.state
            .lock()
            .expect("scripted transport lock")
            .requests
            .clone()
    }
}

impl Transport for ScriptedTransport {
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> SeamFuture<'a, Result<HttpResponse, TransportError>> {
        let response = {
            let mut state = self.state.lock().expect("scripted transport lock");
            state.requests.push(request);
            state.responses.pop_front()
        };
        Box::pin(async move {
            let Some(response) = response else {
                return Err(TransportError {
                    message: "script exhausted".into(),
                });
            };
            let delay = response.delay;
            let stream = stream::unfold(
                (response.chunks.into_iter(), delay),
                |(mut chunks, delay)| async move {
                    if let Some(delay) = delay {
                        tokio::time::sleep(delay).await;
                    }
                    let item = loop {
                        let chunk = chunks.next()?;
                        match chunk {
                            ScriptedChunk::Bytes(bytes) => break Ok(Bytes::from(bytes)),
                            ScriptedChunk::Delay(delay) => tokio::time::sleep(delay).await,
                            ScriptedChunk::Error(message) => break Err(TransportError { message }),
                            ScriptedChunk::Pending => {
                                std::future::pending::<()>().await;
                                unreachable!()
                            }
                        }
                    };
                    Some((item, (chunks, None)))
                },
            );
            let body: ByteStream = Box::pin(stream);
            Ok(HttpResponse {
                status: response.status,
                headers: response.headers,
                body,
            })
        })
    }
}
