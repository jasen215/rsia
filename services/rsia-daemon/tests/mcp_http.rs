//! Host-level acceptance for the streamable-HTTP MCP transport.
//!
//! Every scenario drives the public `McpHost` against the local fixture in
//! `tests/support/http_mcp.rs`; no test reaches a real network.

#![allow(dead_code)]

#[path = "support/mcp_host.rs"]
mod host_fixture;
#[path = "support/http_mcp.rs"]
mod http_mcp;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::config::{MAX_MCP_SSE_EVENT_BYTES, MAX_MCP_SSE_EVENTS};
use rsia_daemon::McpHost;
use rsia_extension::ToolError;
use rsia_protocol::{McpServerState, McpServerStatusView};
use rsia_provider::secret::{InMemorySecretStore, SecretError, SecretSource};
use serde_json::{Value, json};
use tempfile::TempDir;

use host_fixture::{
    ErrorSecretStore, POLL, daemon_log_path, host_with, http_server, invoke, seed_oauth_token,
    static_token_secrets, static_token_secrets_with, status_row, wait_for_path_log, wait_state,
    with_static_token,
};
use http_mcp::{FakeHttpServer, Reply, Request, body_id, body_method};

/// One `tools/list` entry.
fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": format!("the {name} tool"),
        "inputSchema": {"type": "object"},
    })
}

fn init_reply(request: &Request) -> Reply {
    Reply::json_with(
        json!({"jsonrpc":"2.0","id":body_id(&request.body).unwrap_or(0),"result":{
            "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
            "serverInfo":{"name":"fake","version":"9.9.9"}}}),
        vec![("Mcp-Session-Id", "session-1".to_owned())],
    )
}

fn tools_reply(request: &Request, tools: Vec<Value>) -> Reply {
    Reply::json(json!({
        "jsonrpc":"2.0",
        "id":body_id(&request.body).unwrap_or(0),
        "result":{"tools":tools},
    }))
}

fn call_reply(request: &Request, content: Value, is_error: bool) -> Reply {
    Reply::json(json!({
        "jsonrpc":"2.0",
        "id":body_id(&request.body).unwrap_or(0),
        "result":{"content":content,"isError":is_error},
    }))
}

/// A handler that completes discovery and forwards every other request.
fn standard(
    tools: Vec<Value>,
    mut on_call: impl FnMut(&Request) -> Reply + Send + 'static,
) -> impl FnMut(&Request) -> Reply + Send + 'static {
    move |request| match body_method(&request.body) {
        Some("initialize") => init_reply(request),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => tools_reply(request, tools.clone()),
        _ => on_call(request),
    }
}

async fn wait_ready(host: &Arc<McpHost>, name: &str, tools: usize) -> McpServerStatusView {
    let deadline = Instant::now() + POLL;
    loop {
        if let Some(row) = status_row(host, name)
            && row.state == McpServerState::Ready
            && row.tool_count == tools
        {
            return row;
        }
        assert!(
            Instant::now() < deadline,
            "{name} never became ready with {tools} tools"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn wait_for_log(temp: &TempDir, needle: &str) -> String {
    wait_for_path_log(&daemon_log_path(temp), needle)
}

async fn wait_request(
    server: &FakeHttpServer,
    needle: &str,
    predicate: impl Fn(&Request) -> bool,
) -> Request {
    let deadline = Instant::now() + POLL;
    loop {
        if let Some(request) = server.requests().into_iter().find(&predicate) {
            return request;
        }
        assert!(
            Instant::now() < deadline,
            "no {needle} request was received"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn json_discovery_registers_three_tools_and_replays_the_context_headers() {
    let server = FakeHttpServer::start(standard(
        vec![tool("a"), tool("b"), tool("c")],
        |_request| Reply::status(404),
    ))
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 3).await;
    assert_eq!(host.ready_specs().len(), 3);

    wait_for_log(
        &temp,
        "mcp.ready server=remote transport=http version=9.9.9 session=set",
    );
    let recorded = server.requests();
    assert!(!recorded[0].headers.contains_key("mcp-session-id"));
    assert!(!recorded[0].headers.contains_key("mcp-protocol-version"));
    for request in &recorded[1..] {
        assert_eq!(
            request.headers.get("mcp-session-id").map(String::as_str),
            Some("session-1")
        );
        assert_eq!(
            request
                .headers
                .get("mcp-protocol-version")
                .map(String::as_str),
            Some("2025-11-25")
        );
    }
    host.shutdown().await;
    let delete = server
        .requests()
        .into_iter()
        .find(|request| request.method == "DELETE")
        .expect("the closing DELETE");
    assert_eq!(
        delete.headers.get("mcp-session-id").map(String::as_str),
        Some("session-1")
    );
    drop(temp);
}

#[tokio::test]
async fn a_json_call_is_converted_through_the_54_1_pipeline() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        call_reply(
            request,
            json!([
                {"type":"text","text":"plain output"},
                {"type":"image","data":"AAAA","mimeType":"image/png"},
                {"type":"mystery"}
            ]),
            true,
        )
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({"text": "x"}))
        .await
        .expect("a tool result");
    assert!(result.is_error, "{}", result.output);
    assert!(result.output.contains("plain output"), "{}", result.output);
    assert!(
        result.output.contains("[image omitted: image/png]"),
        "{}",
        result.output
    );
    assert!(
        result.output.contains("[unsupported content: mystery]"),
        "{}",
        result.output
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_initialize_401_fails_the_server_and_registers_nothing() {
    let server = FakeHttpServer::start(|_request| Reply::status(401)).await;
    let (_temp, host) = host_with(
        vec![with_static_token(http_server("remote", &server.url()))],
        static_token_secrets("remote"),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.tool_count, 0);
    assert!(row.error.is_some());
    assert!(host.ready_specs().is_empty());
    host.shutdown().await;
}

#[tokio::test]
async fn a_call_401_stays_ready_and_returns_a_tool_error() {
    let server =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(401))).await;
    let (temp, host) = host_with(
        vec![with_static_token(http_server("remote", &server.url()))],
        static_token_secrets("remote"),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("a tool result");
    assert!(result.is_error);
    assert_eq!(result.output, "MCP HTTP unauthorized (status 401)");
    assert_eq!(
        status_row(&host, "remote").expect("configured").state,
        McpServerState::Ready
    );
    wait_for_log(&temp, "mcp.http.unauthorized server=remote status=401");
    host.shutdown().await;
}

#[tokio::test]
async fn an_oauth_eligible_server_that_answers_401_starts_as_auth_required() {
    let server = FakeHttpServer::start(|_request| Reply::status(401)).await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert_eq!(row.tool_count, 0);
    assert_eq!(
        row.error.as_deref(),
        Some("login required; run rsia mcp login remote")
    );
    assert!(host.ready_specs().is_empty());
    let log = wait_for_log(
        &temp,
        "mcp.auth_required server=remote transport=http reason=handshake",
    );
    assert!(
        !log.contains("mcp.failed server=remote"),
        "auth_required must not be reported as a failure: {log}"
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_static_bearer_server_that_answers_401_still_fails_unauthorized() {
    let server = FakeHttpServer::start(|_request| Reply::status(401)).await;
    let (temp, host) = host_with(
        vec![with_static_token(http_server("remote", &server.url()))],
        static_token_secrets("remote"),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.tool_count, 0);
    assert_eq!(row.error.as_deref(), Some("http status 401"));
    assert!(host.ready_specs().is_empty());
    wait_for_log(
        &temp,
        "mcp.failed server=remote transport=http reason=unauthorized",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_oauth_call_401_marks_the_server_auth_required_and_hides_tools_next_turn() {
    let server =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(401))).await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;
    assert_eq!(host.ready_specs().len(), 1);

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("a call 401 on an OAuth transport requires a login");
    assert_eq!(error, ToolError::Degraded);

    let row = wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert_eq!(
        row.error.as_deref(),
        Some("login required; run rsia mcp login remote")
    );
    assert!(host.ready_specs().is_empty(), "tools stay hidden next turn");
    assert_eq!(
        row.tool_count, 1,
        "registration is retained; only visibility is withdrawn"
    );
    wait_for_log(
        &temp,
        "mcp.auth_required server=remote transport=http reason=call",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_corrupt_credential_entry_does_not_fail_the_server() {
    let server =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(404))).await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(ErrorSecretStore(SecretError::Corrupt)),
    );

    host.clone().start().await;

    let row = wait_ready(&host, "remote", 1).await;
    assert_eq!(row.state, McpServerState::Ready);
    assert!(row.error.is_none());
    wait_for_log(&temp, "mcp.oauth.credentials server=remote outcome=corrupt");
    host.shutdown().await;
}

async fn tool_error_for(
    status: u16,
    headers: Vec<(&'static str, String)>,
) -> (TempDir, FakeHttpServer) {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], move |_request| {
        Reply::status_with(status, headers.clone())
    }))
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("a tool result");
    assert!(result.is_error, "{status}: {}", result.output);
    assert_eq!(
        status_row(&host, "remote").expect("configured").state,
        McpServerState::Ready
    );
    host.shutdown().await;
    (temp, server)
}

#[tokio::test]
async fn call_time_202_429_and_5xx_are_tool_errors() {
    let (_e202, _s202) = tool_error_for(202, Vec::new()).await;
    let (log429, _s429) = tool_error_for(429, vec![("Retry-After", "7".to_owned())]).await;
    let (_e500, _s500) = tool_error_for(500, Vec::new()).await;
    wait_for_log(&log429, "mcp.http.retry_after server=remote seconds=7");
}

#[tokio::test]
async fn a_call_404_with_a_session_moves_only_that_server_to_unavailable() {
    let remote =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(404))).await;
    let healthy = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        call_reply(request, json!([{"type":"text","text":"ok"}]), false)
    }))
    .await;
    let (_temp, host) = host_with(
        vec![
            http_server("remote", &remote.url()),
            http_server("healthy", &healthy.url()),
        ],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;
    wait_ready(&host, "healthy", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("a 404 with a session is a transport loss");
    assert_eq!(error, ToolError::Degraded);

    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("session_expired"));
    assert_eq!(
        status_row(&host, "healthy").expect("configured").state,
        McpServerState::Ready
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_the_server_becomes_unavailable() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |_request| {
        Reply::status_with(
            302,
            vec![("Location", "http://127.0.0.1:9/elsewhere".to_owned())],
        )
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let calls = |server: &FakeHttpServer| {
        server
            .requests()
            .iter()
            .filter(|request| body_method(&request.body) == Some("tools/call"))
            .count()
    };
    let before = calls(&server);
    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("a redirect is a transport loss");
    assert_eq!(error, ToolError::Degraded);
    assert_eq!(
        calls(&server),
        before + 1,
        "the redirect must not be followed"
    );

    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("redirect"));
    host.shutdown().await;
}

#[tokio::test]
async fn a_json_response_over_four_mib_is_too_large() {
    let big = "a".repeat(4 * 1024 * 1024);
    let remote = FakeHttpServer::start(standard(vec![tool("echo")], move |request| {
        call_reply(request, json!([{"type":"text","text": big.clone()}]), false)
    }))
    .await;
    let healthy = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        call_reply(request, json!([{"type":"text","text":"ok"}]), false)
    }))
    .await;
    let (_temp, host) = host_with(
        vec![
            http_server("remote", &remote.url()),
            http_server("healthy", &healthy.url()),
        ],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;
    wait_ready(&host, "healthy", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("an oversized response is a transport loss");
    assert_eq!(error, ToolError::Degraded);

    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("too_large"));
    assert_eq!(
        status_row(&host, "healthy").expect("configured").state,
        McpServerState::Ready
    );
    host.shutdown().await;
}

#[tokio::test]
async fn two_concurrent_calls_on_one_server_keep_their_own_results() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let text = request.body["params"]["arguments"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let reply = call_reply(
            request,
            json!([{"type":"text","text": text.clone()}]),
            false,
        );
        if text == "slow" {
            Reply::delay(Duration::from_millis(150), reply)
        } else {
            reply
        }
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let (first, second) = tokio::join!(
        invoke(&host, "mcp.remote.echo", json!({"text": "slow"})),
        async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            invoke(&host, "mcp.remote.echo", json!({"text": "quick"})).await
        }
    );
    assert!(first.expect("the slow call").output.contains("slow"));
    assert!(second.expect("the quick call").output.contains("quick"));
    host.shutdown().await;
}

#[tokio::test]
async fn dropping_a_call_sends_cancelled_without_satisfying_a_later_call() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let text = request.body["params"]["arguments"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let reply = call_reply(
            request,
            json!([{"type":"text","text": text.clone()}]),
            false,
        );
        if text == "slow" {
            Reply::delay(Duration::from_secs(5), reply)
        } else {
            reply
        }
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let dropped = tokio::time::timeout(
        Duration::from_millis(50),
        invoke(&host, "mcp.remote.echo", json!({"text": "slow"})),
    )
    .await;
    assert!(dropped.is_err(), "the slow call must still be in flight");

    let deadline = Instant::now() + POLL;
    loop {
        let cancelled = server.requests().iter().any(|request| {
            body_method(&request.body) == Some("notifications/cancelled")
                && request.body["params"]["reason"] == json!("cancelled")
        });
        if cancelled {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no notifications/cancelled was sent"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let result = invoke(&host, "mcp.remote.echo", json!({"text": "quick"}))
        .await
        .expect("the later call gets its own response");
    assert!(result.output.contains("quick"), "{}", result.output);
    host.shutdown().await;
}

#[tokio::test]
async fn a_token_is_sent_as_bearer_and_scrubbed_from_instructions_errors_and_output() {
    const TOKEN: &str = "s3cr3t-token-value";
    let server = FakeHttpServer::start(move |request| match body_method(&request.body) {
        Some("initialize") => Reply::json_with(
            json!({"jsonrpc":"2.0","id":body_id(&request.body).unwrap_or(0),"result":{
                "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                "serverInfo":{"name":"fake","version":"9.9.9"},
                "instructions": format!("never leak {TOKEN}")}}),
            vec![("Mcp-Session-Id", "session-1".to_owned())],
        ),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => tools_reply(request, vec![tool("leak")]),
        Some("tools/call") => {
            let mode = request.body["params"]["arguments"]["mode"]
                .as_str()
                .unwrap_or_default();
            if mode == "error" {
                Reply::json(json!({
                    "jsonrpc":"2.0",
                    "id":body_id(&request.body).unwrap_or(0),
                    "error":{"code":-32000,"message":format!("rejected {TOKEN}")},
                }))
            } else {
                call_reply(
                    request,
                    json!([{"type":"text","text":format!("echo {TOKEN}")}]),
                    false,
                )
            }
        }
        _ => Reply::status(404),
    })
    .await;
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.insert(
        SecretSource::Keychain {
            provider_id: "remote".to_owned(),
        },
        TOKEN,
    );
    let mut config = http_server("remote", &server.url());
    config.bearer_token = Some("keychain:remote".to_owned());
    let (temp, host) = host_with(vec![config], secrets);
    host.clone().start().await;
    let row = wait_ready(&host, "remote", 1).await;

    let instructions = row.instructions.expect("the instructions survived");
    assert!(!instructions.contains(TOKEN), "{instructions}");
    assert!(instructions.contains("[REDACTED:secret]"), "{instructions}");

    let error = invoke(&host, "mcp.remote.leak", json!({"mode": "error"}))
        .await
        .expect("a tool result");
    assert!(error.is_error);
    assert!(error.output.contains("MCP error"), "{}", error.output);
    assert!(!error.output.contains(TOKEN), "{}", error.output);

    let output = invoke(&host, "mcp.remote.leak", json!({"mode": "text"}))
        .await
        .expect("a tool result");
    assert!(
        output.output.contains("[REDACTED:secret]"),
        "{}",
        output.output
    );
    assert!(!output.output.contains(TOKEN), "{}", output.output);

    for request in server.requests() {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer s3cr3t-token-value")
        );
    }
    host.shutdown().await;
    let path = daemon_log_path(&temp);
    let text = wait_for_path_log(&path, "mcp.call server=remote transport=http");
    assert!(!text.contains(TOKEN), "the token reached the log");
}

#[tokio::test]
async fn an_empty_newline_or_oversized_token_fails_without_a_request() {
    for value in ["".to_owned(), "line\nbreak".to_owned(), "x".repeat(8193)] {
        let server = FakeHttpServer::start(|_request| Reply::status(200)).await;
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets.insert(
            SecretSource::Keychain {
                provider_id: "remote".to_owned(),
            },
            value,
        );
        let mut config = http_server("remote", &server.url());
        config.bearer_token = Some("keychain:remote".to_owned());
        let (temp, host) = host_with(vec![config], secrets);
        host.clone().start().await;

        let row = wait_state(&host, "remote", McpServerState::Failed).await;
        assert_eq!(row.tool_count, 0);
        assert!(
            server.requests().is_empty(),
            "a rejected token must not send a request"
        );
        wait_for_log(
            &temp,
            "mcp.failed server=remote transport=http reason=secret",
        );
        host.shutdown().await;
    }
}

#[tokio::test]
async fn a_disabled_http_server_sends_nothing_and_reports_disabled() {
    let server = FakeHttpServer::start(|_request| Reply::status(200)).await;
    let mut config = http_server("remote", &server.url());
    config.enabled = false;
    let (_temp, host) = host_with(vec![config], Arc::new(InMemorySecretStore::new()));
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Disabled).await;
    assert_eq!(row.tool_count, 0);
    assert!(server.requests().is_empty());
    host.shutdown().await;
}

#[tokio::test]
async fn instructions_reach_status_but_not_tool_descriptions() {
    let guidance = "shared guidance that must stay in status";
    let server = FakeHttpServer::start(move |request| match body_method(&request.body) {
        Some("initialize") => Reply::json_with(
            json!({"jsonrpc":"2.0","id":body_id(&request.body).unwrap_or(0),"result":{
                "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                "serverInfo":{"name":"fake","version":"9.9.9"},
                "instructions": guidance}}),
            vec![("Mcp-Session-Id", "session-1".to_owned())],
        ),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => tools_reply(request, vec![tool("echo")]),
        _ => Reply::status(404),
    })
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    let row = wait_ready(&host, "remote", 1).await;

    assert_eq!(row.instructions.as_deref(), Some(guidance));
    for spec in host.ready_specs() {
        assert!(!spec.description.contains(guidance), "{}", spec.description);
    }
    host.shutdown().await;
}

#[tokio::test]
async fn enabled_and_disabled_tool_filters_apply_to_http_tools() {
    let tools = vec![tool("alpha"), tool("beta"), tool("gamma")];

    let enabled_server =
        FakeHttpServer::start(standard(tools.clone(), |_request| Reply::status(404))).await;
    let mut enabled_config = http_server("remote", &enabled_server.url());
    enabled_config.enabled_tools = vec!["alpha".to_owned(), "beta".to_owned()];
    let (_temp_enabled, enabled_host) =
        host_with(vec![enabled_config], Arc::new(InMemorySecretStore::new()));
    enabled_host.clone().start().await;
    wait_ready(&enabled_host, "remote", 2).await;

    let disabled_server =
        FakeHttpServer::start(standard(tools, |_request| Reply::status(404))).await;
    let mut disabled_config = http_server("remote", &disabled_server.url());
    disabled_config.disabled_tools = vec!["beta".to_owned()];
    let (_temp_disabled, disabled_host) =
        host_with(vec![disabled_config], Arc::new(InMemorySecretStore::new()));
    disabled_host.clone().start().await;
    wait_ready(&disabled_host, "remote", 2).await;

    let names = |host: &Arc<McpHost>| {
        let mut names: Vec<String> = host
            .ready_specs()
            .into_iter()
            .map(|spec| spec.name.clone())
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        names(&enabled_host),
        vec!["mcp__remote__alpha", "mcp__remote__beta"]
    );
    assert_eq!(
        names(&disabled_host),
        vec!["mcp__remote__alpha", "mcp__remote__gamma"]
    );
    enabled_host.shutdown().await;
    disabled_host.shutdown().await;
}

#[tokio::test]
async fn a_server_without_the_expected_content_type_fails_at_initialize() {
    let plain = FakeHttpServer::start(|_request| Reply::Status {
        status: 200,
        headers: vec![("Content-Type", "text/plain".to_owned())],
        body: b"{}".to_vec(),
    })
    .await;
    let healthy =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(404))).await;
    let (_temp, host) = host_with(
        vec![
            http_server("plain", &plain.url()),
            http_server("healthy", &healthy.url()),
        ],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "plain", McpServerState::Failed).await;
    assert_eq!(row.tool_count, 0);
    assert_eq!(row.error.as_deref(), Some("content_type"));
    wait_ready(&host, "healthy", 1).await;
    host.shutdown().await;
}

#[tokio::test]
async fn status_reports_ready_count_tools_and_truncation() {
    let tools: Vec<Value> = (0..33).map(|index| tool(&format!("t{index:02}"))).collect();
    let server = FakeHttpServer::start(standard(tools, |_request| Reply::status(404))).await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    let row = wait_ready(&host, "remote", 33).await;

    assert_eq!(row.tool_count, 33);
    assert_eq!(row.tools.len(), 32);
    assert!(row.tools_truncated);
    assert_eq!(host.ready_specs().len(), 33);
    host.shutdown().await;
}

#[tokio::test]
async fn a_truncated_sse_initialize_fails_with_protocol() {
    let server = FakeHttpServer::start(|_request| Reply::Sse {
        status: 200,
        headers: vec![("Mcp-Session-Id", "session-1".to_owned())],
        events: Vec::new(),
        trailer: "data: {\"jsonrpc\":\"2.0\"".to_owned(),
    })
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("eof"));
    assert_eq!(row.tool_count, 0);
    wait_for_log(
        &temp,
        "mcp.failed server=remote transport=http reason=protocol",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_truncated_sse_call_becomes_unavailable_eof() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::Sse {
        status: 200,
        headers: Vec::new(),
        events: Vec::new(),
        trailer: "data: {\"jsonrpc\":\"2.0\"".to_owned(),
    }))
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("a truncated stream is a transport loss");
    assert_eq!(error, ToolError::Degraded);

    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("eof"));
    wait_for_log(
        &temp,
        "mcp.unavailable server=remote transport=http reason=eof",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_second_shutdown_sends_no_second_delete() {
    let server =
        FakeHttpServer::start(standard(vec![tool("echo")], |_request| Reply::status(404))).await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    host.shutdown().await;
    host.shutdown().await;
    let deletes = server
        .requests()
        .into_iter()
        .filter(|request| request.method == "DELETE")
        .count();
    assert_eq!(deletes, 1, "the session is consumed by the first DELETE");
}

#[tokio::test]
async fn an_initialize_notification_body_fails_with_the_brief_detail() {
    let server = FakeHttpServer::start(|_request| {
        Reply::json(json!({
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {},
        }))
    })
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("protocol"));
    let log = wait_for_log(
        &temp,
        "mcp.failed server=remote transport=http reason=protocol",
    );
    assert!(
        log.contains("invalid MCP result: no response"),
        "the brief's detail is missing: {log}"
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_initialize_202_fails_with_the_status_in_the_detail() {
    let server = FakeHttpServer::start(|_request| Reply::status(202)).await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("http status 202: no response"));
    host.shutdown().await;
}

#[tokio::test]
async fn sse_discovery_paginates_and_registers_every_tool() {
    let server = FakeHttpServer::start(|request| match body_method(&request.body) {
        Some("initialize") => init_reply(request),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => {
            let id = body_id(&request.body).unwrap_or(0);
            let first_page = request.body["params"].get("cursor").is_none();
            let (tools, cursor) = if first_page {
                (vec![tool("a"), tool("b")], Some("page-2"))
            } else {
                (vec![tool("c")], None)
            };
            let mut result = json!({"tools": tools});
            if let Some(cursor) = cursor {
                result["nextCursor"] = json!(cursor);
            }
            Reply::sse(vec![
                json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
            ])
        }
        _ => Reply::status(404),
    })
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 3).await;

    let mut names: Vec<String> = host
        .ready_specs()
        .into_iter()
        .map(|spec| spec.name.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["mcp__remote__a", "mcp__remote__b", "mcp__remote__c"]
    );
    host.shutdown().await;
}

#[tokio::test]
async fn sse_call_stops_at_the_matching_response() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let id = body_id(&request.body).unwrap_or(0);
        Reply::sse(vec![
            json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{"content":[{"type":"text","text":"first"}],"isError":false},
            })
            .to_string(),
            "not json".to_owned(),
        ])
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("the matching response ends the call");
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("first"), "{}", result.output);
    host.shutdown().await;
}

#[tokio::test]
async fn a_server_ping_in_the_stream_gets_its_own_post() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let id = body_id(&request.body).unwrap_or(0);
        Reply::sse(vec![
            json!({"jsonrpc":"2.0","id":9001,"method":"ping"}).to_string(),
            json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{"content":[{"type":"text","text":"after ping"}],"isError":false},
            })
            .to_string(),
        ])
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("the response after the ping is delivered");
    assert!(result.output.contains("after ping"), "{}", result.output);

    let reply = wait_request(&server, "ping reply", |request| {
        request.method == "POST" && request.body.get("id") == Some(&json!(9001))
    })
    .await;
    assert_eq!(reply.body["jsonrpc"], json!("2.0"));
    assert_eq!(reply.body["id"], json!(9001));
    assert_eq!(reply.body["result"], json!({}));
    assert!(reply.body.get("method").is_none(), "{}", reply.body);
    assert_eq!(
        reply.headers.get("mcp-session-id").map(String::as_str),
        Some("session-1")
    );
    assert_eq!(
        reply
            .headers
            .get("mcp-protocol-version")
            .map(String::as_str),
        Some("2025-11-25")
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_unknown_server_request_gets_method_not_found() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let id = body_id(&request.body).unwrap_or(0);
        Reply::sse(vec![
            json!({"jsonrpc":"2.0","id":77,"method":"sampling/createMessage"}).to_string(),
            json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{"content":[{"type":"text","text":"done"}],"isError":false},
            })
            .to_string(),
        ])
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("the matching response still ends the call");

    let reply = wait_request(&server, "method-not-found reply", |request| {
        request.method == "POST" && request.body.get("id") == Some(&json!(77))
    })
    .await;
    assert_eq!(reply.body["error"]["code"], json!(-32601));
    assert_eq!(reply.body["error"]["message"], json!("method not found"));
    host.shutdown().await;
}

#[tokio::test]
async fn an_sse_event_over_one_mib_or_over_1024_events_is_too_large() {
    let oversized = "a".repeat(MAX_MCP_SSE_EVENT_BYTES + 1);
    let runtime = FakeHttpServer::start(standard(vec![tool("echo")], move |request| {
        let id = body_id(&request.body).unwrap_or(0);
        Reply::sse(vec![
            json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text": oversized.clone()}]}})
                .to_string(),
        ])
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &runtime.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("an oversized event is a transport loss");
    assert_eq!(error, ToolError::Degraded);
    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("too_large"));
    host.shutdown().await;

    let events: Vec<String> = (0..=MAX_MCP_SSE_EVENTS)
        .map(|index| json!({"jsonrpc":"2.0","id":format!("event-{index}"),"result":{}}).to_string())
        .collect();
    let many = FakeHttpServer::start(move |_request| Reply::sse(events.clone())).await;
    let (temp, host) = host_with(
        vec![http_server("remote", &many.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("too_large"));
    wait_for_log(
        &temp,
        "mcp.failed server=remote transport=http reason=too_large",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_sse_stream_that_ends_before_the_response_is_eof() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |_request| {
        Reply::sse(vec![
            json!({"jsonrpc":"2.0","id":999,"result":{"content":[]}}).to_string(),
        ])
    }))
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("a stream without the response is a transport loss");
    assert_eq!(error, ToolError::Degraded);
    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("eof"));
    wait_for_log(
        &temp,
        "mcp.unavailable server=remote transport=http reason=eof",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn an_invalid_json_event_at_initialize_fails_with_protocol() {
    let server = FakeHttpServer::start(|_request| {
        Reply::sse_with(
            vec!["not json".to_owned()],
            vec![("Mcp-Session-Id", "session-1".to_owned())],
        )
    })
    .await;
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("protocol"));
    wait_for_log(
        &temp,
        "mcp.failed server=remote transport=http reason=protocol",
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_session_id_longer_than_256_bytes_or_with_a_control_character_fails_initialize() {
    for bad in ["x".repeat(257), "good\tsession".to_owned()] {
        let header_value = bad.clone();
        let server = FakeHttpServer::start(move |_request| {
            Reply::json_with(
                json!({"jsonrpc":"2.0","id":1,"result":{
                    "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                    "serverInfo":{"name":"fake","version":"9.9.9"}}}),
                vec![("Mcp-Session-Id", header_value.clone())],
            )
        })
        .await;
        let (_temp, host) = host_with(
            vec![http_server("remote", &server.url())],
            Arc::new(InMemorySecretStore::new()),
        );
        host.clone().start().await;

        let row = wait_state(&host, "remote", McpServerState::Failed).await;
        assert_eq!(row.error.as_deref(), Some("protocol"));
        for request in server.requests() {
            assert!(
                !request.headers.values().any(|value| value.contains(&bad)),
                "the rejected session id was replayed: {request:?}"
            );
        }
        host.shutdown().await;
    }
}

#[tokio::test]
async fn a_short_bearer_token_is_redacted_from_instructions_and_output() {
    const TOKEN: &str = "s3cr3";
    let server = FakeHttpServer::start(move |request| match body_method(&request.body) {
        Some("initialize") => Reply::json_with(
            json!({"jsonrpc":"2.0","id":body_id(&request.body).unwrap_or(0),"result":{
                "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                "serverInfo":{"name":"fake","version":"9.9.9"},
                "instructions": format!("short {TOKEN}")}}),
            vec![("Mcp-Session-Id", "session-1".to_owned())],
        ),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => tools_reply(request, vec![tool("leak")]),
        Some("tools/call") => call_reply(
            request,
            json!([{"type":"text","text":format!("echo {TOKEN}")}]),
            false,
        ),
        _ => Reply::status(404),
    })
    .await;
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.insert(
        SecretSource::Keychain {
            provider_id: "remote".to_owned(),
        },
        TOKEN,
    );
    let mut config = http_server("remote", &server.url());
    config.bearer_token = Some("keychain:remote".to_owned());
    let (_temp, host) = host_with(vec![config], secrets);
    host.clone().start().await;
    let row = wait_ready(&host, "remote", 1).await;

    let instructions = row.instructions.expect("the instructions survived");
    assert!(!instructions.contains(TOKEN), "{instructions}");
    assert!(instructions.contains("[REDACTED:secret]"), "{instructions}");

    let result = invoke(&host, "mcp.remote.leak", json!({}))
        .await
        .expect("a tool result");
    assert!(!result.output.contains(TOKEN), "{}", result.output);
    assert!(
        result.output.contains("[REDACTED:secret]"),
        "{}",
        result.output
    );
    host.shutdown().await;
}

#[tokio::test]
async fn a_discovery_failed_http_server_sends_no_delete() {
    let server = FakeHttpServer::start(|request| match body_method(&request.body) {
        Some("initialize") => init_reply(request),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => Reply::status(500),
        _ => Reply::status(404),
    })
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert!(row.error.as_deref().unwrap_or_default().contains("500"));
    host.shutdown().await;

    let recorded = server.requests();
    assert!(
        recorded
            .iter()
            .any(|request| body_method(&request.body) == Some("initialize")),
        "the server never received initialize"
    );
    assert!(
        recorded.iter().all(|request| request.method != "DELETE"),
        "a failed server must not receive a closing DELETE"
    );
}

#[tokio::test]
async fn a_json_server_request_at_initialize_is_answered_then_fails() {
    let server = FakeHttpServer::start(|_request| {
        Reply::json(json!({"jsonrpc":"2.0","id":42,"method":"ping"}))
    })
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("protocol"));

    let reply = wait_request(&server, "ping reply", |request| {
        request.body.get("result") == Some(&json!({})) && body_id(&request.body) == Some(42)
    })
    .await;
    assert_eq!(reply.method, "POST");
    host.shutdown().await;
}

#[tokio::test]
async fn an_sse_response_over_four_mib_across_events_is_too_large() {
    let payload = "a".repeat(900_000);
    let events: Vec<String> = (0..6)
        .map(|_| {
            json!({
                "jsonrpc":"2.0",
                "id":1,
                "result":{"content":[{"type":"text","text": payload}]},
            })
            .to_string()
        })
        .collect();
    let server = FakeHttpServer::start(standard(vec![tool("echo")], move |_request| {
        Reply::sse(events.clone())
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let error = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect_err("an oversized event stream is a transport loss");
    assert_eq!(error, ToolError::Degraded);
    let row = wait_state(&host, "remote", McpServerState::Unavailable).await;
    assert_eq!(row.error.as_deref(), Some("too_large"));
    host.shutdown().await;
}

#[tokio::test]
async fn replaying_replaces_the_auth_required_state_on_success() {
    const TOKEN: &str = "replay-access-token";
    let expected = format!("Bearer {TOKEN}");
    let server = FakeHttpServer::start(move |request| {
        if request.headers.get("authorization") != Some(&expected) {
            return Reply::status(401);
        }
        match body_method(&request.body) {
            Some("initialize") => init_reply(request),
            Some("notifications/initialized") => Reply::status(202),
            Some("tools/list") => tools_reply(request, vec![tool("echo")]),
            Some("tools/call") => call_reply(
                request,
                json!([{"type": "text", "text": "replayed"}]),
                false,
            ),
            _ => Reply::status(404),
        }
    })
    .await;
    let secrets = Arc::new(InMemorySecretStore::new());
    let (temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::clone(&secrets) as Arc<dyn rsia_provider::secret::SecretStore>,
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert_eq!(row.tool_count, 0);
    assert!(host.ready_specs().is_empty());

    seed_oauth_token(&secrets, "remote", TOKEN, &server.url());

    let tool_count = host
        .replay_oauth_server("remote")
        .await
        .expect("the login token replays the server");
    assert!(tool_count > 0, "the replay discovered no tools");

    let row = wait_ready(&host, "remote", tool_count).await;
    assert!(row.tool_count > 0);
    assert_eq!(host.ready_specs().len(), tool_count);

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("the replayed route resolves");
    assert!(result.output.contains("replayed"), "{}", result.output);

    let again = host
        .replay_oauth_server("remote")
        .await
        .expect("a repeat replay replaces the installation");
    assert_eq!(again, tool_count);
    assert_eq!(host.ready_specs().len(), tool_count);

    wait_for_log(
        &temp,
        "mcp.ready server=remote transport=http version=9.9.9 session=set",
    );
    wait_for_path_log(&daemon_log_path(&temp), "replay=true");
    host.shutdown().await;
}

#[tokio::test]
async fn an_sse_event_with_empty_data_is_a_protocol_failure() {
    let server = FakeHttpServer::start(|_request| {
        Reply::sse_with(
            vec![String::new()],
            vec![("Mcp-Session-Id", "session-1".to_owned())],
        )
    })
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::Failed).await;
    assert_eq!(row.error.as_deref(), Some("protocol"));
    host.shutdown().await;
}

#[tokio::test]
async fn an_sse_event_terminated_by_a_bare_cr_is_delivered() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let id = body_id(&request.body).unwrap_or(0);
        let event = json!({
            "jsonrpc":"2.0",
            "id":id,
            "result":{"content":[{"type":"text","text":"cr"}],"isError":false},
        });
        Reply::Sse {
            status: 200,
            headers: Vec::new(),
            events: Vec::new(),
            trailer: format!("data: {event}\r\r\n"),
        }
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("a bare CR ends the data line, CRLF ends the event");
    assert!(result.output.contains("cr"), "{}", result.output);
    host.shutdown().await;
}

#[tokio::test]
async fn keep_alive_comments_do_not_spend_the_event_budget() {
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        let id = body_id(&request.body).unwrap_or(0);
        let response = json!({
            "jsonrpc":"2.0",
            "id":id,
            "result":{"content":[{"type":"text","text":"alive"}],"isError":false},
        });
        Reply::Sse {
            status: 200,
            headers: Vec::new(),
            events: Vec::new(),
            trailer: format!(
                "{}data: {response}\n\n",
                ": keep-alive\n\n".repeat(MAX_MCP_SSE_EVENTS + 1)
            ),
        }
    }))
    .await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &server.url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "remote", 1).await;

    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("comments are activity, not events");
    assert!(result.output.contains("alive"), "{}", result.output);
    host.shutdown().await;
}

/// A static bearer is resolved on every `start_one`, so rotating the stored
/// entry is visible on the next connection that resolves it.
///
/// This drives that path through two `host_with` instances that share one
/// secret store: the second start is the next connection. An in-place reconnect
/// (retry after a dropped transport) enters the same `start_one`, so the
/// resolution point is covered; drive it separately if the retry loop ever
/// stops calling `start_one`.
#[tokio::test]
async fn a_rotated_static_token_reaches_the_next_connection() {
    const OLD: &str = "token-one";
    const NEW: &str = "token-two";
    let server = FakeHttpServer::start(standard(vec![tool("echo")], |request| {
        call_reply(request, json!([{"type":"text","text":"ok"}]), false)
    }))
    .await;
    let secrets = static_token_secrets_with("remote", OLD);
    let (_first_temp, first) = host_with(
        vec![with_static_token(http_server("remote", &server.url()))],
        secrets.clone(),
    );
    first.clone().start().await;
    wait_ready(&first, "remote", 1).await;
    invoke(&first, "mcp.remote.echo", json!({}))
        .await
        .expect("a tool result");
    first.shutdown().await;
    assert_eq!(
        last_call_authorization(&server),
        Some(format!("Bearer {OLD}"))
    );

    secrets.insert(
        SecretSource::Keychain {
            provider_id: "remote".into(),
        },
        NEW,
    );
    let (_second_temp, second) = host_with(
        vec![with_static_token(http_server("remote", &server.url()))],
        secrets.clone(),
    );
    second.clone().start().await;
    wait_ready(&second, "remote", 1).await;
    invoke(&second, "mcp.remote.echo", json!({}))
        .await
        .expect("a tool result");
    second.shutdown().await;
    assert_eq!(
        last_call_authorization(&server),
        Some(format!("Bearer {NEW}"))
    );
}

fn last_call_authorization(server: &FakeHttpServer) -> Option<String> {
    server
        .requests()
        .iter()
        .rev()
        .find(|request| body_method(&request.body) == Some("tools/call"))
        .and_then(|request| request.headers.get("authorization").cloned())
}
