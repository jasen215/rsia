//! The transport-neutral MCP protocol layer.
//!
//! [`McpProtocol`] speaks one server's handshake, `tools/list` walk, and
//! `tools/call` requests over any [`McpMessageTransport`]. Nothing here
//! branches on the transport: the message interface is the three sending
//! methods, and the remaining trait members are lifecycle hooks the host
//! needs to keep its 54.1 behavior.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::config::{MAX_MCP_TOOL_PAGES, MCP_INIT_TIMEOUT_MS};
use rsia_extension::SeamFuture;
use serde_json::{Value, json};

use crate::mcp::tool::{RawTool, RawToolAnnotations};

/// The protocol version this client asks for during the handshake.
pub(crate) const REQUESTED_PROTOCOL_VERSION: &str = "2025-11-25";

/// The handshake versions this client accepts in a server's `initialize`
/// response, oldest first.
pub(crate) const ACCEPTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// Why a server's transport stopped being usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportReason {
    /// The child process exited.
    Exit,
    /// The stream reached end of file or failed a read.
    Eof,
    /// The peer broke the JSON-RPC framing contract.
    Protocol,
    /// A message exceeded [`rsia_core::config::MAX_MCP_MESSAGE_BYTES`].
    TooLarge,
    /// Writing a message failed.
    Write,
    /// The HTTP client could not connect or the request timed out.
    Connect,
    /// TLS setup or certificate verification failed.
    Tls,
    /// Reading an HTTP response body failed.
    Body,
    /// The response carried an unsupported `Content-Type`.
    ContentType,
    /// The server answered with a redirect, which is never followed.
    Redirect,
    /// The server no longer knows the session from the `Mcp-Session-Id` we sent.
    SessionExpired,
}

impl TransportReason {
    /// The lowercase name used in log lines.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Exit => "exit",
            Self::Eof => "eof",
            Self::Protocol => "protocol",
            Self::TooLarge => "too_large",
            Self::Write => "write",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Body => "body",
            Self::ContentType => "content_type",
            Self::Redirect => "redirect",
            Self::SessionExpired => "session_expired",
        }
    }
}

/// What one successful handshake and `tools/list` walk produced.
#[derive(Debug, PartialEq)]
pub(crate) struct Discovery {
    /// `serverInfo.version` when the server sent a string.
    pub server_version: Option<String>,
    /// The optional `instructions` string from `initialize`.
    pub instructions: Option<String>,
    /// Every tool from every page, in arrival order.
    pub tools: Vec<RawTool>,
}

/// What one successful `initialize` handshake produced.
#[derive(Debug, PartialEq)]
pub(crate) struct InitOutcome {
    /// `serverInfo.version` when the server sent a string.
    pub server_version: Option<String>,
    /// The optional `instructions` string from `initialize`.
    pub instructions: Option<String>,
    /// Whether the negotiated capabilities advertise `tools`.
    pub tools_supported: bool,
}

/// Why one server did not complete the handshake or tool discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiscoveryFailure {
    /// The remaining startup budget (or the per-step cap) ran out.
    Timeout,
    /// The transport is gone, so no response can arrive.
    Transport,
    /// The server answered with a JSON-RPC error.
    Rpc(String),
    /// `initialize` returned a missing, non-string, or unaccepted version.
    Version(String),
    /// A response broke the discovery contract (shape, cursor, ordering).
    Protocol(String),
    /// The server answered with a non-success HTTP status.
    Status(u16),
    /// The server answered 401 or 403.
    Unauthorized(u16),
    /// The server needs a fresh OAuth login before it will answer.
    AuthRequired,
    /// The transport failed with a specific HTTP reason.
    Lost(TransportReason),
}

/// Why one `tools/call` (or any request) did not produce a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallFailure {
    /// The in-flight table is full; nothing was written.
    Busy,
    /// The transport is gone, so no response can arrive.
    Transport,
    /// The server answered with a JSON-RPC error object.
    Rpc { code: i64, message: String },
    /// The server answered with a non-success HTTP status.
    HttpStatus { status: u16 },
    /// The server answered 401 or 403.
    Unauthorized { status: u16 },
    /// The server needs a fresh OAuth login before it will answer.
    AuthRequired,
    /// The transport failed with a specific HTTP reason.
    Lost(TransportReason),
}

/// The message interface every MCP transport implements.
pub(crate) trait McpMessageTransport: Send + Sync {
    /// Sends one request and waits for the response with its id.
    fn request<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>>;

    /// Sends one notification; transport failures answer for that transport.
    fn notify<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<(), CallFailure>>;

    /// Releases the transport and whatever process or session backs it.
    fn close<'a>(&'a self) -> SeamFuture<'a, ()>;

    /// Whether the transport has stopped being usable.
    fn is_lost(&self) -> bool {
        false
    }

    /// A bounded, transport-specific failure detail, when there is one.
    fn stderr_summary(&self) -> Option<String> {
        None
    }

    /// Stops the transport without waiting, for the host's `Drop`.
    fn kill_now(&self) {}

    /// Whether the transport holds a resumable server session.
    fn has_session(&self) -> bool {
        false
    }

    /// Forgets a captured session without sending a closing request.
    fn clear_session(&self) {}
}

impl<T: McpMessageTransport + ?Sized> McpMessageTransport for Arc<T> {
    fn request<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>> {
        (**self).request(method, params)
    }

    fn notify<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<(), CallFailure>> {
        (**self).notify(method, params)
    }

    fn close<'a>(&'a self) -> SeamFuture<'a, ()> {
        (**self).close()
    }

    fn is_lost(&self) -> bool {
        (**self).is_lost()
    }

    fn stderr_summary(&self) -> Option<String> {
        (**self).stderr_summary()
    }

    fn kill_now(&self) {
        (**self).kill_now();
    }

    fn has_session(&self) -> bool {
        (**self).has_session()
    }

    fn clear_session(&self) {
        (**self).clear_session();
    }
}

/// One server's protocol conversation over a message transport.
pub(crate) struct McpProtocol<T: McpMessageTransport> {
    transport: T,
}

impl<T: McpMessageTransport> McpProtocol<T> {
    /// Wraps a connected transport in the protocol layer.
    #[must_use]
    pub(crate) fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Performs the `initialize` handshake.
    ///
    /// `deadline` is the absolute startup deadline. Each step is bounded by
    /// the smaller of [`MCP_INIT_TIMEOUT_MS`] and the time left before
    /// `deadline`, so the total budget always wins and a step never hangs.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryFailure::Timeout`] when a step has no budget left or
    /// elapses, [`DiscoveryFailure::Transport`] when the connection is gone,
    /// [`DiscoveryFailure::Rpc`] when the server answered with an error,
    /// [`DiscoveryFailure::Version`] when the handshake version is not
    /// accepted, and [`DiscoveryFailure::Protocol`] when a response violates
    /// the handshake contract.
    pub(crate) async fn initialize(
        &self,
        deadline: Instant,
    ) -> Result<InitOutcome, DiscoveryFailure> {
        let initialize = self
            .step(
                deadline,
                "initialize",
                json!({
                    "protocolVersion": REQUESTED_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "rsia",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                }),
            )
            .await?;

        let object = initialize.as_object().ok_or_else(|| {
            DiscoveryFailure::Version("initialize result is not an object".to_owned())
        })?;
        let version = object
            .get("protocolVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DiscoveryFailure::Version("protocolVersion is missing or not a string".to_owned())
            })?;
        if !ACCEPTED_PROTOCOL_VERSIONS.contains(&version) {
            return Err(DiscoveryFailure::Version(version.to_owned()));
        }

        let server_version = object
            .get("serverInfo")
            .and_then(Value::as_object)
            .and_then(|info| info.get("version"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let instructions = object
            .get("instructions")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let budget = step_budget(deadline)?;
        match tokio::time::timeout(
            budget,
            self.transport
                .notify("notifications/initialized", json!({})),
        )
        .await
        {
            Err(_) => return Err(DiscoveryFailure::Timeout),
            Ok(Ok(())) => {}
            Ok(Err(CallFailure::Unauthorized { status })) => {
                return Err(DiscoveryFailure::Unauthorized(status));
            }
            Ok(Err(CallFailure::AuthRequired)) => return Err(DiscoveryFailure::AuthRequired),
            Ok(Err(failure)) => {
                return Err(DiscoveryFailure::Protocol(format!(
                    "initialized notification failed: {failure:?}"
                )));
            }
        }

        let tools_supported = object
            .get("capabilities")
            .and_then(Value::as_object)
            .and_then(|capabilities| capabilities.get("tools"))
            .is_some_and(|tools| !tools.is_null());
        Ok(InitOutcome {
            server_version,
            instructions,
            tools_supported,
        })
    }

    /// Reads every page of `tools/list`.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`McpProtocol::initialize`], plus
    /// [`DiscoveryFailure::Protocol`] when a page breaks the discovery
    /// contract (shape, cursor, ordering).
    pub(crate) async fn list_tools(
        &self,
        deadline: Instant,
    ) -> Result<Vec<RawTool>, DiscoveryFailure> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _page in 0..MAX_MCP_TOOL_PAGES {
            let params = match &cursor {
                Some(cursor) => json!({"cursor": cursor}),
                None => json!({}),
            };
            let result = self.step(deadline, "tools/list", params).await?;
            let object = result.as_object().ok_or_else(|| {
                DiscoveryFailure::Protocol("tools/list result is not an object".to_owned())
            })?;
            let entries = object
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DiscoveryFailure::Protocol("tools/list result has no tools array".to_owned())
                })?;
            tools.extend(entries.iter().map(map_raw_tool));

            // `null` is treated as absent: only a cursor string continues.
            let next = match object.get("nextCursor") {
                None | Some(Value::Null) => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .filter(|cursor| !cursor.is_empty())
                        .ok_or_else(|| {
                            DiscoveryFailure::Protocol(
                                "nextCursor is not a non-empty string".to_owned(),
                            )
                        })?
                        .to_owned(),
                ),
            };
            let Some(next) = next else { break };
            if cursor.as_deref() == Some(next.as_str()) {
                return Err(DiscoveryFailure::Protocol(
                    "nextCursor repeats the previous cursor".to_owned(),
                ));
            }
            cursor = Some(next);
        }
        Ok(tools)
    }

    /// Calls one raw tool by name.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`McpMessageTransport::request`].
    pub(crate) async fn call(
        &self,
        raw_tool: &str,
        arguments: Value,
    ) -> Result<Value, CallFailure> {
        self.transport
            .request(
                "tools/call",
                json!({"name": raw_tool, "arguments": arguments}),
            )
            .await
    }

    /// Releases the transport, whatever its lifecycle hooks require.
    pub(crate) async fn shutdown(&self) {
        self.transport.close().await;
    }

    /// Runs one request under the per-step cap and the startup deadline.
    async fn step(
        &self,
        deadline: Instant,
        method: &str,
        params: Value,
    ) -> Result<Value, DiscoveryFailure> {
        let step = step_budget(deadline)?;
        match tokio::time::timeout(step, self.transport.request(method, params)).await {
            Err(_) => Err(DiscoveryFailure::Timeout),
            Ok(Ok(value)) => Ok(value),
            Ok(Err(CallFailure::Rpc { message, .. })) => Err(DiscoveryFailure::Rpc(message)),
            Ok(Err(CallFailure::Busy | CallFailure::Transport)) => Err(DiscoveryFailure::Transport),
            Ok(Err(CallFailure::HttpStatus {
                status: status @ (202 | 204),
            })) => Err(DiscoveryFailure::Protocol(format!(
                "http status {status}: no response"
            ))),
            Ok(Err(CallFailure::HttpStatus { status })) => Err(DiscoveryFailure::Status(status)),
            Ok(Err(CallFailure::Unauthorized { status })) => {
                Err(DiscoveryFailure::Unauthorized(status))
            }
            Ok(Err(CallFailure::AuthRequired)) => Err(DiscoveryFailure::AuthRequired),
            Ok(Err(CallFailure::Lost(reason))) => Err(DiscoveryFailure::Lost(reason)),
        }
    }
}

/// The budget one step may use: the per-step cap and the startup deadline.
fn step_budget(deadline: Instant) -> Result<Duration, DiscoveryFailure> {
    let budget = Duration::from_millis(MCP_INIT_TIMEOUT_MS)
        .min(deadline.saturating_duration_since(Instant::now()));
    if budget.is_zero() {
        Err(DiscoveryFailure::Timeout)
    } else {
        Ok(budget)
    }
}

/// Performs the handshake and then, when supported, the `tools/list` walk.
///
/// The host and the moved 54.1 discovery tests share this composition, so the
/// production path is the tested path.
pub(crate) async fn discover(
    session: &(impl McpSession + ?Sized),
    deadline: Instant,
) -> Result<Discovery, DiscoveryFailure> {
    let initialize = session.initialize(deadline).await?;
    let tools = if initialize.tools_supported {
        session.list_tools(deadline).await?
    } else {
        Vec::new()
    };
    Ok(Discovery {
        server_version: initialize.server_version,
        instructions: initialize.instructions,
        tools,
    })
}

/// The four protocol operations the host drives, plus lifecycle hooks.
pub(crate) trait McpSession: Send + Sync {
    /// Performs the `initialize` handshake.
    fn initialize<'a>(
        &'a self,
        deadline: Instant,
    ) -> SeamFuture<'a, Result<InitOutcome, DiscoveryFailure>>;

    /// Reads every page of `tools/list`.
    fn list_tools<'a>(
        &'a self,
        deadline: Instant,
    ) -> SeamFuture<'a, Result<Vec<RawTool>, DiscoveryFailure>>;

    /// Calls one raw tool by name.
    fn call<'a>(
        &'a self,
        raw_tool: &'a str,
        arguments: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>>;

    /// Releases the transport.
    fn shutdown<'a>(&'a self) -> SeamFuture<'a, ()>;

    /// Whether the transport has stopped being usable.
    fn is_lost(&self) -> bool;

    /// A bounded, transport-specific failure detail, when there is one.
    fn stderr_summary(&self) -> Option<String>;

    /// Stops the transport without waiting, for the host's `Drop`.
    fn kill_now(&self);

    /// Whether the transport holds a resumable server session.
    fn has_session(&self) -> bool;

    /// Forgets a captured session without sending a closing request.
    fn clear_session(&self);
}

impl<T: McpMessageTransport> McpSession for McpProtocol<T> {
    fn initialize<'a>(
        &'a self,
        deadline: Instant,
    ) -> SeamFuture<'a, Result<InitOutcome, DiscoveryFailure>> {
        Box::pin(async move { McpProtocol::initialize(self, deadline).await })
    }

    fn list_tools<'a>(
        &'a self,
        deadline: Instant,
    ) -> SeamFuture<'a, Result<Vec<RawTool>, DiscoveryFailure>> {
        Box::pin(async move { McpProtocol::list_tools(self, deadline).await })
    }

    fn call<'a>(
        &'a self,
        raw_tool: &'a str,
        arguments: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>> {
        Box::pin(async move { McpProtocol::call(self, raw_tool, arguments).await })
    }

    fn shutdown<'a>(&'a self) -> SeamFuture<'a, ()> {
        Box::pin(async move { McpProtocol::shutdown(self).await })
    }

    fn is_lost(&self) -> bool {
        self.transport.is_lost()
    }

    fn stderr_summary(&self) -> Option<String> {
        self.transport.stderr_summary()
    }

    fn kill_now(&self) {
        self.transport.kill_now();
    }

    fn has_session(&self) -> bool {
        self.transport.has_session()
    }

    fn clear_session(&self) {
        self.transport.clear_session();
    }
}

/// Maps one raw `tools/list` entry, dropping every member of the wrong type.
fn map_raw_tool(entry: &Value) -> RawTool {
    let object = entry.as_object();
    let annotations = object
        .and_then(|entry| entry.get("annotations"))
        .and_then(Value::as_object);
    let hint = |key: &str| {
        annotations
            .and_then(|annotations| annotations.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    RawTool {
        name: object
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        description: object
            .and_then(|entry| entry.get("description"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        title: object
            .and_then(|entry| entry.get("title"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        input_schema: object
            .and_then(|entry| entry.get("inputSchema"))
            .filter(|schema| schema.is_object())
            .cloned(),
        annotations: RawToolAnnotations {
            read_only_hint: hint("readOnlyHint"),
            destructive_hint: hint("destructiveHint"),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rsia_extension::SeamFuture;
    use serde_json::{Value, json};

    use super::{
        CallFailure, DiscoveryFailure, McpMessageTransport, McpProtocol,
        REQUESTED_PROTOCOL_VERSION, map_raw_tool,
    };

    #[test]
    fn annotations_are_read_from_tools_list_entries() {
        let annotated = map_raw_tool(&json!({
            "name": "t",
            "annotations": {"readOnlyHint": true, "destructiveHint": true},
        }));
        assert!(annotated.annotations.read_only_hint);
        assert!(annotated.annotations.destructive_hint);

        let absent = map_raw_tool(&json!({"name": "t"}));
        assert!(!absent.annotations.read_only_hint);
        assert!(!absent.annotations.destructive_hint);

        let wrong_type = map_raw_tool(&json!({
            "name": "t",
            "annotations": {"readOnlyHint": "yes", "destructiveHint": 1},
        }));
        assert!(!wrong_type.annotations.read_only_hint);
        assert!(!wrong_type.annotations.destructive_hint);
    }

    /// Answers `initialize` and never resolves a notification.
    struct NeverNotify;

    impl McpMessageTransport for NeverNotify {
        fn request<'a>(
            &'a self,
            method: &'a str,
            _params: Value,
        ) -> SeamFuture<'a, Result<Value, CallFailure>> {
            Box::pin(async move {
                assert_eq!(method, "initialize");
                Ok(json!({
                    "protocolVersion": REQUESTED_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake", "version": "1.0.0"},
                }))
            })
        }

        fn notify<'a>(
            &'a self,
            _method: &'a str,
            _params: Value,
        ) -> SeamFuture<'a, Result<(), CallFailure>> {
            Box::pin(std::future::pending())
        }

        fn close<'a>(&'a self) -> SeamFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn an_initialized_notification_without_an_answer_is_a_timeout() {
        let protocol = McpProtocol::new(NeverNotify);
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            protocol.initialize(deadline).await,
            Err(DiscoveryFailure::Timeout)
        );
    }
}
