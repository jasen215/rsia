//! The streamable-HTTP MCP transport: JSON-RPC over `POST`, matching by id,
//! capturing the session and protocol version, and mapping every HTTP outcome
//! to a [`CallFailure`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue,
};
use rsia_core::config::{
    MAX_MCP_MESSAGE_BYTES, MAX_MCP_SESSION_ID_BYTES, MAX_MCP_SSE_EVENT_BYTES, MAX_MCP_SSE_EVENTS,
    MCP_HTTP_CONNECT_TIMEOUT_MS, MCP_HTTP_DELETE_TIMEOUT_MS, McpServerConfig,
};
use rsia_core::sse::{SseDecoder, SseError, SseEvent};
use rsia_extension::{SeamFuture, SecretValue};
use serde_json::{Value, json};

use crate::log::DaemonLog;
use crate::mcp::http_sse::{ContentKind, content_kind, parse_event};
use crate::mcp::protocol::{CallFailure, McpMessageTransport, TransportReason};
use crate::sync::lock;

/// The session header defined by the streamable-HTTP transport.
const MCP_SESSION_ID: &str = "mcp-session-id";
/// The negotiated protocol version header.
const MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";
/// The longest a best-effort detached POST may take.
const DETACHED_POST_TIMEOUT: Duration = Duration::from_secs(10);

/// The credential source behind one HTTP transport.
///
/// A static bearer token never refreshes; an OAuth-backed source owns the
/// token record and can refresh it once after a 401.
pub(crate) trait HttpAuth: Send + Sync {
    /// Whether a 401 may be recovered by refreshing and retrying once.
    fn is_oauth(&self) -> bool {
        false
    }

    /// The bearer token for the next request, when there is one.
    fn token(&self) -> Option<Arc<SecretValue>> {
        None
    }

    /// Refreshes the token after a 401.
    fn refresh<'a>(&'a self) -> SeamFuture<'a, Result<(), RefreshFailure>> {
        Box::pin(async { Err(RefreshFailure::NoToken) })
    }
}

/// A fixed bearer token, used by configured `bearer_token` servers.
pub(crate) struct StaticToken(pub(crate) Option<Arc<SecretValue>>);

impl HttpAuth for StaticToken {
    fn token(&self) -> Option<Arc<SecretValue>> {
        self.0.clone()
    }
}

/// Why refreshing an OAuth token did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshFailure {
    /// No token record exists, so there is nothing to refresh.
    NoToken,
    /// The authorization server rejected the refresh grant.
    Rejected,
    /// The refresh request could not reach the authorization server.
    Transport,
    /// The refreshed token could not be written to the credential store.
    Persist,
}

impl RefreshFailure {
    /// The lowercase name used in log lines.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NoToken => "no_token",
            Self::Rejected => "rejected",
            Self::Transport => "transport",
            Self::Persist => "persist",
        }
    }
}

/// Builds the HTTP client shared by every configured server; the builder's
/// message reports a TLS backend that cannot initialize.
pub(crate) fn build_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_millis(MCP_HTTP_CONNECT_TIMEOUT_MS))
        .user_agent(format!("rsia/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| error.to_string())
}

/// Why one server's HTTP transport could not be constructed.
pub(crate) struct HttpBuildFailure {
    pub reason: &'static str,
    pub detail: String,
}

/// One server's streamable-HTTP transport.
pub(crate) struct HttpTransport {
    server: String,
    endpoint: reqwest::Url,
    client: reqwest::Client,
    auth: Arc<dyn HttpAuth>,
    session: Mutex<Option<String>>,
    protocol_version: Mutex<Option<String>>,
    next_id: AtomicU64,
    lost: Mutex<Option<TransportReason>>,
    log: Arc<DaemonLog>,
}

impl HttpTransport {
    /// Builds a transport for one configured server.
    ///
    /// # Errors
    ///
    /// Returns [`HttpBuildFailure`] when the validated URL is absent or cannot
    /// be parsed.
    pub(crate) fn new(
        server: &McpServerConfig,
        client: reqwest::Client,
        auth: Arc<dyn HttpAuth>,
        log: Arc<DaemonLog>,
    ) -> Result<Self, HttpBuildFailure> {
        let Some(url) = server.url.as_deref() else {
            return Err(HttpBuildFailure {
                reason: "unsupported",
                detail: "missing url".to_owned(),
            });
        };
        let endpoint = reqwest::Url::parse(url).map_err(|_| HttpBuildFailure {
            reason: "unsupported",
            detail: "invalid url".to_owned(),
        })?;
        Ok(Self {
            server: server.name.clone(),
            endpoint,
            client,
            auth,
            session: Mutex::new(None),
            protocol_version: Mutex::new(None),
            next_id: AtomicU64::new(0),
            lost: Mutex::new(None),
            log,
        })
    }

    /// Whether the transport has stopped being usable.
    pub(crate) fn is_lost(&self) -> bool {
        lock(&self.lost).is_some()
    }

    /// Whether the server issued a session id.
    pub(crate) fn has_session(&self) -> bool {
        lock(&self.session).is_some()
    }

    /// Forgets the session so a later close sends no `DELETE`.
    pub(crate) fn clear_session(&self) {
        *lock(&self.session) = None;
    }

    /// Sends one request and waits for the response with its id; a transport
    /// level failure is recorded so later calls fail fast.
    pub(crate) async fn request(&self, method: &str, params: Value) -> Result<Value, CallFailure> {
        if let Some(reason) = *lock(&self.lost) {
            return Err(CallFailure::Lost(reason));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body =
            serde_json::to_vec(&message).map_err(|_| self.lose(TransportReason::Protocol))?;
        let headers = self.headers(method != "initialize");
        let mut guard = CancelGuard {
            transport: self,
            headers: headers.clone(),
            id,
            armed: true,
        };
        let outcome = self.exchange(&headers, id, method, &body).await;
        let outcome = self
            .retry_after_refresh(&mut guard, outcome, id, method, &body)
            .await;
        guard.disarm();
        outcome
    }

    /// Refreshes once after a 401 on an OAuth transport, and retries the same
    /// JSON-RPC id.
    ///
    /// Only a 401 is recoverable; a 403 is a tool-level error and refreshes
    /// nothing.
    async fn retry_after_refresh(
        &self,
        guard: &mut CancelGuard<'_>,
        outcome: Result<Value, CallFailure>,
        id: u64,
        method: &str,
        body: &[u8],
    ) -> Result<Value, CallFailure> {
        let Err(CallFailure::Unauthorized { status }) = outcome else {
            return outcome;
        };
        if status != 401 || !self.auth.is_oauth() {
            return outcome;
        }
        if let Err(failure) = self.auth.refresh().await {
            self.log.debug(&format!(
                "mcp.http.refresh_failed server={} reason={}",
                self.server,
                failure.as_str()
            ));
            return Err(CallFailure::AuthRequired);
        }
        let headers = self.headers(method != "initialize");
        // A cancelled retry must carry the fresh token, not the stale one.
        guard.headers = headers.clone();
        match self.exchange(&headers, id, method, body).await {
            Err(CallFailure::Unauthorized { .. }) => Err(CallFailure::AuthRequired),
            other => other,
        }
    }

    /// Sends one notification; only HTTP status failures are reported.
    pub(crate) async fn notify(&self, method: &str, params: Value) -> Result<(), CallFailure> {
        if let Some(reason) = *lock(&self.lost) {
            return Err(CallFailure::Lost(reason));
        }
        let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let body =
            serde_json::to_vec(&message).map_err(|_| self.lose(TransportReason::Protocol))?;
        let headers = self.headers(true);
        let response = self
            .client
            .post(self.endpoint.clone())
            .headers(headers.clone())
            .body(body)
            .send()
            .await
            .map_err(|error| self.lose(classify_reqwest(&error)))?;
        let status = response.status().as_u16();
        if matches!(status, 200 | 202 | 204) {
            return Ok(());
        }
        let failure = self.http_failure(status, response.headers());
        if status == 401
            && self.auth.is_oauth()
            && matches!(failure, CallFailure::Unauthorized { .. })
        {
            return Err(CallFailure::AuthRequired);
        }
        Err(failure)
    }

    /// Sends the closing `DELETE` when the server issued a session id.
    pub(crate) async fn close(&self) {
        let headers = self.headers(true);
        // Consuming the session makes a repeated close a true no-op.
        if lock(&self.session).take().is_none() {
            return;
        }
        let request = self
            .client
            .delete(self.endpoint.clone())
            .headers(headers)
            .send();
        let outcome =
            tokio::time::timeout(Duration::from_millis(MCP_HTTP_DELETE_TIMEOUT_MS), request).await;
        match outcome {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => self.log.debug(&format!(
                "mcp.http.delete_failed server={} reason={} kind={}",
                self.server,
                classify_reqwest(&error).as_str(),
                error_kind(&error)
            )),
            Err(_) => self.log.debug(&format!(
                "mcp.http.delete_failed server={} error=timeout",
                self.server
            )),
        }
    }

    /// Stops the transport without waiting.
    pub(crate) fn kill_now(&self) {
        self.lose(TransportReason::Protocol);
    }

    /// Runs one `POST` and parses its response.
    async fn exchange(
        &self,
        headers: &HeaderMap,
        id: u64,
        method: &str,
        body: &[u8],
    ) -> Result<Value, CallFailure> {
        let response = self
            .client
            .post(self.endpoint.clone())
            .headers(headers.clone())
            .body(body.to_vec())
            .send()
            .await
            .map_err(|error| self.lose(classify_reqwest(&error)))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(self.http_failure(status, response.headers()));
        }
        let session = response.headers().get(MCP_SESSION_ID).cloned();
        let kind = content_kind(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
        )
        .ok_or_else(|| self.lose(TransportReason::ContentType))?;
        let result = match kind {
            ContentKind::Json => self.read_json(response, id).await?,
            ContentKind::Sse => self.read_sse(response, id).await?,
        };
        if method == "initialize" {
            if let Some(header) = session {
                let value = header
                    .to_str()
                    .map_err(|_| self.lose(TransportReason::Protocol))?;
                if !is_valid_session_id(value) {
                    return Err(self.lose(TransportReason::Protocol));
                }
                *lock(&self.session) = Some(value.to_owned());
            }
            if let Some(version) = result.get("protocolVersion").and_then(Value::as_str) {
                *lock(&self.protocol_version) = Some(version.to_owned());
            }
        }
        Ok(result)
    }

    /// Reads one JSON response object and matches it by id.
    async fn read_json(
        &self,
        mut response: reqwest::Response,
        id: u64,
    ) -> Result<Value, CallFailure> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| self.lose(TransportReason::Body))?
        {
            if body.len() + chunk.len() > MAX_MCP_MESSAGE_BYTES {
                return Err(self.lose(TransportReason::TooLarge));
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| self.lose(TransportReason::Protocol))?;
        if !value.is_object() {
            return Err(self.lose(TransportReason::Protocol));
        }
        if value.get("method").is_some() {
            if value.get("id").is_some_and(|id| !id.is_null()) {
                self.reply_to_server_request(&value);
            }
            self.log.debug(&format!(
                "mcp.http.invalid_result server={} cause=server_request detail=\"invalid MCP result: no response\"",
                self.server
            ));
            return Err(self.lose(TransportReason::Protocol));
        }
        if value.get("id").and_then(Value::as_u64) != Some(id) {
            self.log.debug(&format!(
                "mcp.http.invalid_result server={} cause=unmatched detail=\"invalid MCP result: no response\"",
                self.server
            ));
            return Err(self.lose(TransportReason::Protocol));
        }
        self.matched_response(&value)
    }

    /// Reads one event stream and returns the matching response.
    async fn read_sse(
        &self,
        mut response: reqwest::Response,
        id: u64,
    ) -> Result<Value, CallFailure> {
        let mut decoder = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let mut total = 0usize;
        let mut events_seen = 0usize;
        loop {
            let chunk = match response
                .chunk()
                .await
                .map_err(|_| self.lose(TransportReason::Body))?
            {
                Some(chunk) => chunk,
                None => break,
            };
            total += chunk.len();
            if total > MAX_MCP_MESSAGE_BYTES {
                return Err(self.lose(TransportReason::TooLarge));
            }
            let events = decoder.push(&chunk).map_err(|error| match error {
                SseError::EventTooLarge => self.lose(TransportReason::TooLarge),
            })?;
            if let Some(value) = self.matching_event(events, id, &mut events_seen)? {
                return Ok(value);
            }
        }
        // A tail event without a blank line is truncation: report `Eof`.
        let _ = decoder.finish();
        Err(self.lose(TransportReason::Eof))
    }

    /// Returns the matching response among `events`, or `None`.
    ///
    /// Comment-only blocks are activity: they are neither counted nor parsed.
    /// An event with a `data` field but an empty value is a protocol failure,
    /// and the `MAX_MCP_SSE_EVENTS` budget counts only non-empty `data` events.
    ///
    /// A server request is answered on its own `POST` and the stream
    /// continues; a notification (no id) is ignored.
    fn matching_event(
        &self,
        events: Vec<SseEvent>,
        id: u64,
        events_seen: &mut usize,
    ) -> Result<Option<Value>, CallFailure> {
        for event in events {
            if !event.has_data {
                // A comment-only block is activity, not an event.
                continue;
            }
            if event.data.is_empty() {
                return Err(self.lose(TransportReason::Protocol));
            }
            *events_seen += 1;
            if *events_seen > MAX_MCP_SSE_EVENTS {
                return Err(self.lose(TransportReason::TooLarge));
            }
            let value =
                parse_event(&event.data).map_err(|_| self.lose(TransportReason::Protocol))?;
            if value.get("method").is_some() {
                if value.get("id").is_some_and(|id| !id.is_null()) {
                    self.reply_to_server_request(&value);
                }
                continue;
            }
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                return self.matched_response(&value).map(Some);
            }
            self.log
                .debug(&format!("mcp.http.unmatched_event server={}", self.server));
        }
        Ok(None)
    }

    /// Answers one server request on a detached `POST`.
    ///
    /// `ping` succeeds with an empty result; every other method gets
    /// `-32601`. The reply is best effort: a send failure is logged at debug
    /// and never changes the transport's state.
    fn reply_to_server_request(&self, message: &Value) {
        if self.is_lost() {
            return;
        }
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let reply = if message.get("method").and_then(Value::as_str) == Some("ping") {
            json!({"jsonrpc": "2.0", "id": id, "result": {}})
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": "method not found"},
            })
        };
        let Ok(body) = serde_json::to_vec(&reply) else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let client = self.client.clone();
        let endpoint = self.endpoint.clone();
        let headers = self.headers(true);
        let log = Arc::clone(&self.log);
        let server = self.server.clone();
        handle.spawn(async move {
            let sent = tokio::time::timeout(
                DETACHED_POST_TIMEOUT,
                client.post(endpoint).headers(headers).body(body).send(),
            )
            .await;
            match sent {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => log.debug(&format!(
                    "mcp.http.reply_failed server={server} reason={} kind={}",
                    classify_reqwest(&error).as_str(),
                    error_kind(&error)
                )),
                Err(_) => log.debug(&format!(
                    "mcp.http.reply_failed server={server} reason=timeout"
                )),
            }
        });
    }

    /// Records one transport failure and returns it.
    fn lose(&self, reason: TransportReason) -> CallFailure {
        *lock(&self.lost) = Some(reason);
        CallFailure::Lost(reason)
    }

    /// Extracts one matching response, recording a transport-level failure.
    fn matched_response(&self, value: &Value) -> Result<Value, CallFailure> {
        response_result(value).map_err(|failure| match failure {
            CallFailure::Lost(reason) => self.lose(reason),
            other => other,
        })
    }

    /// Maps one non-success status through the specification's table.
    fn http_failure(&self, status: u16, headers: &HeaderMap) -> CallFailure {
        match status {
            202 | 204 => CallFailure::HttpStatus { status },
            401 | 403 => {
                self.log.warn(&format!(
                    "mcp.http.unauthorized server={} status={status}",
                    self.server
                ));
                CallFailure::Unauthorized { status }
            }
            404 if self.has_session() => self.lose(TransportReason::SessionExpired),
            300..=399 => self.lose(TransportReason::Redirect),
            429 => {
                let seconds = headers
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .map_or_else(|| "unknown".to_owned(), |seconds| seconds.to_string());
                self.log.info(&format!(
                    "mcp.http.retry_after server={} seconds={seconds}",
                    self.server
                ));
                CallFailure::HttpStatus { status }
            }
            status => CallFailure::HttpStatus { status },
        }
    }

    /// Builds the fixed header set, optionally with the session context.
    fn headers(&self, include_context: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        if let Some(token) = self.auth.token()
            && let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        {
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
        }
        if include_context {
            if let Some(session) = lock(&self.session).as_deref()
                && let Ok(value) = HeaderValue::from_str(session)
            {
                headers.insert(MCP_SESSION_ID, value);
            }
            if let Some(version) = lock(&self.protocol_version).as_deref()
                && let Ok(value) = HeaderValue::from_str(version)
            {
                headers.insert(MCP_PROTOCOL_VERSION, value);
            }
        }
        headers
    }
}

impl McpMessageTransport for HttpTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>> {
        Box::pin(HttpTransport::request(self, method, params))
    }

    fn notify<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<(), CallFailure>> {
        Box::pin(HttpTransport::notify(self, method, params))
    }

    fn close<'a>(&'a self) -> SeamFuture<'a, ()> {
        Box::pin(HttpTransport::close(self))
    }

    fn is_lost(&self) -> bool {
        HttpTransport::is_lost(self)
    }

    fn kill_now(&self) {
        HttpTransport::kill_now(self);
    }

    fn has_session(&self) -> bool {
        HttpTransport::has_session(self)
    }

    fn clear_session(&self) {
        HttpTransport::clear_session(self);
    }
}

/// Posts a best-effort `notifications/cancelled` when the request is dropped.
struct CancelGuard<'a> {
    transport: &'a HttpTransport,
    headers: HeaderMap,
    id: u64,
    armed: bool,
}

impl CancelGuard<'_> {
    /// Marks the request as completed, suppressing the cancellation.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let client = self.transport.client.clone();
        let endpoint = self.transport.endpoint.clone();
        let headers = self.headers.clone();
        let log = Arc::clone(&self.transport.log);
        let server = self.transport.server.clone();
        let id = self.id;
        handle.spawn(async move {
            let message = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": id, "reason": "cancelled"},
            });
            let Ok(body) = serde_json::to_vec(&message) else {
                return;
            };
            let sent = tokio::time::timeout(
                DETACHED_POST_TIMEOUT,
                client.post(endpoint).headers(headers).body(body).send(),
            )
            .await;
            match sent {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => log.debug(&format!(
                    "mcp.http.cancel_failed server={server} reason={} kind={}",
                    classify_reqwest(&error).as_str(),
                    error_kind(&error)
                )),
                Err(_) => log.debug(&format!(
                    "mcp.http.cancel_failed server={server} reason=timeout"
                )),
            }
        });
    }
}

/// Whether a response header is a usable session id.
fn is_valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MCP_SESSION_ID_BYTES
        && !value.chars().any(char::is_control)
}

/// Extracts the result or JSON-RPC error from one matching response. An
/// explicit `"error": null` is absent, not a protocol loss.
fn response_result(value: &Value) -> Result<Value, CallFailure> {
    if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
        let Some(error) = error.as_object() else {
            return Err(CallFailure::Lost(TransportReason::Protocol));
        };
        return Err(CallFailure::Rpc {
            code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("MCP error")
                .to_owned(),
        });
    }
    Ok(value.get("result").cloned().unwrap_or(Value::Null))
}

/// Maps one `reqwest` failure to a transport reason.
fn classify_reqwest(error: &reqwest::Error) -> TransportReason {
    // A TLS or certificate failure is also a connect failure, so the source
    // chain is inspected first: `reason=tls` must stay reachable.
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string().to_ascii_lowercase();
        if text.contains("tls") || text.contains("certificate") {
            return TransportReason::Tls;
        }
        source = cause.source();
    }
    TransportReason::Connect
}

/// Names the `reqwest` failure class without rendering its URL-bearing detail.
fn error_kind(error: &reqwest::Error) -> &'static str {
    [
        (error.is_timeout(), "timeout"),
        (error.is_connect(), "connect"),
        (error.is_body(), "body"),
        (error.is_decode(), "decode"),
        (error.is_request(), "request"),
        (error.is_redirect(), "redirect"),
        (error.is_status(), "status"),
        (error.is_builder(), "builder"),
    ]
    .into_iter()
    .find_map(|(matched, name)| matched.then_some(name))
    .unwrap_or("other")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use rsia_core::config::McpServerConfig;
    use rsia_extension::{SeamFuture, SecretValue};

    use super::{
        CallFailure, HttpAuth, HttpTransport, RefreshFailure, StaticToken, TransportReason,
        build_client, response_result,
    };
    use crate::log::{DaemonLog, LogLevel};
    use crate::sync::lock;

    /// An OAuth-shaped credential source whose refresh swaps in `fresh`.
    struct FakeAuth {
        oauth: bool,
        token: Mutex<Option<Arc<SecretValue>>>,
        refreshes: AtomicUsize,
        succeed: bool,
    }

    impl FakeAuth {
        fn oauth(succeed: bool) -> Self {
            Self {
                oauth: true,
                token: Mutex::new(Some(Arc::new(SecretValue::new("stale")))),
                refreshes: AtomicUsize::new(0),
                succeed,
            }
        }
    }

    impl HttpAuth for FakeAuth {
        fn is_oauth(&self) -> bool {
            self.oauth
        }

        fn token(&self) -> Option<Arc<SecretValue>> {
            lock(&self.token).clone()
        }

        fn refresh<'a>(&'a self) -> SeamFuture<'a, Result<(), RefreshFailure>> {
            Box::pin(async move {
                self.refreshes.fetch_add(1, Ordering::SeqCst);
                if !self.succeed {
                    return Err(RefreshFailure::Rejected);
                }
                *lock(&self.token) = Some(Arc::new(SecretValue::new("fresh")));
                Ok(())
            })
        }
    }

    /// Serves one HTTP request per status, in order, on a loopback port.
    async fn responder(statuses: Vec<u16>, requests: Arc<AtomicUsize>) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the loopback listener");
        let address = listener.local_addr().expect("the bound address");
        tokio::spawn(async move {
            for status in statuses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                requests.fetch_add(1, Ordering::SeqCst);
                let request = read_request(&mut socket).await;
                let id = serde_json::from_slice::<Value>(&request)
                    .ok()
                    .and_then(|value| value.get("id").and_then(Value::as_u64))
                    .unwrap_or(0);
                let response = if status == 200 {
                    let body =
                        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"ok\":true}}}}");
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 {status} Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    )
                };
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{address}")
    }

    /// Reads one request body, using its `Content-Length`.
    async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
        read_full_request(socket).await.1
    }

    /// Reads one request's header block (lowercased) and body.
    async fn read_full_request(socket: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = socket.read(&mut chunk).await.unwrap_or(0);
            if read == 0 {
                return (String::new(), Vec::new());
            }
            buffer.extend_from_slice(&chunk[..read]);
            let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buffer.len() >= end + 4 + length {
                return (head, buffer[end + 4..].to_vec());
            }
        }
    }

    /// Extracts the `authorization` header from a lowercased header block.
    fn authorization(head: &str) -> Option<String> {
        head.lines()
            .find_map(|line| line.strip_prefix("authorization:"))
            .map(|value| value.trim().to_owned())
    }

    /// Serves a 401, then holds the retried request open and reports the
    /// bearer of the follow-up cancellation `POST`.
    async fn cancel_observer(sender: tokio::sync::mpsc::UnboundedSender<String>) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the loopback listener");
        let address = listener.local_addr().expect("the bound address");
        tokio::spawn(async move {
            // The first attempt is rejected.
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let _ = read_full_request(&mut socket).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
            let _ = socket.shutdown().await;

            // The retried request is read and never answered.
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let _ = read_full_request(&mut socket).await;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(socket);
            });

            // The cancellation reports the bearer it arrived with.
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let (head, _) = read_full_request(&mut socket).await;
            let _ = sender.send(authorization(&head).unwrap_or_default());
            let _ = socket
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
            let _ = socket.shutdown().await;
        });
        format!("http://{address}")
    }

    fn config(url: &str) -> McpServerConfig {
        serde_json::from_value(json!({"name": "test", "transport": "http", "url": url}))
            .expect("a valid server config")
    }

    /// Builds a transport against the loopback responder in `url`.
    fn transport(url: &str, auth: Arc<dyn HttpAuth>, logs: &tempfile::TempDir) -> HttpTransport {
        let log = Arc::new(
            DaemonLog::open_with_level(logs.path(), LogLevel::Debug).expect("the daemon log"),
        );
        let Ok(transport) =
            HttpTransport::new(&config(url), build_client().expect("a client"), auth, log)
        else {
            panic!("the transport should build");
        };
        transport
    }

    #[test]
    fn a_non_object_error_is_a_protocol_failure() {
        assert_eq!(
            response_result(&json!({"jsonrpc": "2.0", "id": 1, "error": "boom"})),
            Err(CallFailure::Lost(TransportReason::Protocol))
        );
        assert_eq!(
            response_result(&json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})),
            Ok(json!({"ok": true}))
        );
    }

    #[test]
    fn an_explicit_null_error_is_treated_as_absent() {
        assert_eq!(
            response_result(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": null,
                "result": {"ok": true},
            })),
            Ok(json!({"ok": true}))
        );
        assert_eq!(
            response_result(&json!({"jsonrpc": "2.0", "id": 1, "error": null})),
            Ok(Value::Null)
        );
    }

    #[tokio::test]
    async fn a_401_on_an_oauth_transport_refreshes_once_and_retries() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![401, 200], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(true));
        let transport = transport(&url, auth.clone(), &logs);

        assert_eq!(
            transport.request("tools/call", json!({})).await,
            Ok(json!({"ok": true}))
        );
        assert_eq!(auth.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_second_401_after_refresh_is_auth_required() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![401, 401], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(true));
        let transport = transport(&url, auth.clone(), &logs);

        assert_eq!(
            transport.request("tools/call", json!({})).await,
            Err(CallFailure::AuthRequired)
        );
        assert_eq!(auth.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_refresh_is_auth_required() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![401, 200], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(false));
        let transport = transport(&url, auth.clone(), &logs);

        assert_eq!(
            transport.request("tools/call", json!({})).await,
            Err(CallFailure::AuthRequired)
        );
        assert_eq!(auth.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_403_on_an_oauth_transport_does_not_refresh() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![403], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(true));
        let transport = transport(&url, auth.clone(), &logs);

        assert_eq!(
            transport.request("tools/call", json!({})).await,
            Err(CallFailure::Unauthorized { status: 403 })
        );
        assert_eq!(auth.refreshes.load(Ordering::SeqCst), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(!transport.is_lost());
    }

    #[tokio::test]
    async fn a_notify_401_on_an_oauth_transport_is_auth_required() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![401], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(true));
        let transport = transport(&url, auth, &logs);

        assert_eq!(
            transport
                .notify("notifications/initialized", json!({}))
                .await,
            Err(CallFailure::AuthRequired)
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_cancelled_retry_sends_the_fresh_token() {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let url = cancel_observer(sender).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(FakeAuth::oauth(true));
        let transport = transport(&url, auth.clone(), &logs);

        // The retry hangs, so the timeout drops the request future and the
        // `CancelGuard` posts `notifications/cancelled`.
        let outcome = tokio::time::timeout(
            Duration::from_millis(200),
            transport.request("tools/call", json!({})),
        )
        .await;
        assert!(outcome.is_err());
        assert_eq!(auth.refreshes.load(Ordering::SeqCst), 1);

        let header = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the cancellation should arrive")
            .expect("the bearer should be reported");
        assert_eq!(header, "bearer fresh");
    }

    #[tokio::test]
    async fn a_static_bearer_401_is_not_an_auth_failure() {
        let requests = Arc::new(AtomicUsize::new(0));
        let url = responder(vec![401], Arc::clone(&requests)).await;
        let logs = tempfile::TempDir::new().expect("log dir");
        let auth = Arc::new(StaticToken(Some(Arc::new(SecretValue::new("static")))));
        let transport = transport(&url, auth, &logs);

        assert_eq!(
            transport.request("tools/call", json!({})).await,
            Err(CallFailure::Unauthorized { status: 401 })
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }
}
