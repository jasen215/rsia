//! Process-level acceptance for the streamable-HTTP MCP transport.
//!
//! Every scenario starts the real daemon binary against the local fixture in
//! `tests/support/http_mcp.rs`. Each fixture runs on its own multi-thread Tokio
//! runtime, which stays alive for as long as the daemon it serves. Waits poll
//! the daemon with a deadline; no scenario depends on a fixed sleep for
//! readiness, and every daemon is terminated and reaped.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

mod support;

#[path = "support/http_mcp.rs"]
mod http_mcp;

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rsia_protocol::{
    AgentId, ClientId, McpServerState, McpServerStatusView, SecurityStatusView, SessionId,
};
use rsia_provider::secret::{SecretSource, SecretStore, SecretValue, SystemSecretStore};
use rsia_storage::DataPaths;
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};
use serde_json::{Value, json};
use support::{Daemon, call, paths, spawn_ready, temp_root, wait_for_log};
use tempfile::TempDir;

use http_mcp::{FakeHttpServer, Reply, Request, body_id, body_method};

/// The longest any status or log poll waits before failing the test.
const POLL: Duration = Duration::from_secs(10);

/// One dedicated multi-thread runtime for a fixture server.
///
/// The caller keeps it alive until the daemon it serves has been stopped, so
/// the connection tasks the fixture spawned stay scheduled.
fn server_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime for the fixture")
}

/// The Agent table appended to every fixture document, so the startup
/// projection keeps the seeded row.
const AGENT_TABLE: &str = "\n[agents.agent-a]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n";

/// Write `config.toml` under `root`.
fn write_config(root: &Path, servers: &str) {
    std::fs::create_dir_all(root).expect("data root");
    std::fs::write(root.join("config.toml"), format!("{servers}{AGENT_TABLE}"))
        .expect("config.toml");
}

/// One `[mcp.servers.<name>]` block for `url`, with `extra` appended verbatim.
fn http_config(name: &str, url: &str, extra: &str) -> String {
    format!("[mcp.servers.{name}]\nurl = \"{url}\"\n{extra}")
}

/// One `tools/list` entry.
fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": format!("the {name} tool"),
        "inputSchema": {"type": "object"},
    })
}

/// A successful `initialize` reply, optionally carrying `instructions`.
fn initialize(request: &Request, instructions: Option<&str>) -> Reply {
    let mut result = json!({
        "protocolVersion": "2025-11-25",
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "fake", "version": "9.9.9"},
    });
    if let Some(text) = instructions {
        result["instructions"] = json!(text);
    }
    Reply::json_with(
        json!({
            "jsonrpc": "2.0",
            "id": body_id(&request.body).unwrap_or(0),
            "result": result,
        }),
        vec![("Mcp-Session-Id", "session-1".to_owned())],
    )
}

/// A `tools/list` reply carrying `tools`.
fn tools_reply(request: &Request, tools: Vec<Value>) -> Reply {
    Reply::json(json!({
        "jsonrpc": "2.0",
        "id": body_id(&request.body).unwrap_or(0),
        "result": {"tools": tools},
    }))
}

/// A handler that answers discovery, accepts notifications, and forwards calls.
fn standard(
    tools: Vec<Value>,
    instructions: Option<String>,
    mut on_call: impl FnMut(&Request) -> Reply + Send + 'static,
) -> impl FnMut(&Request) -> Reply + Send + 'static {
    move |request| {
        if request.method == "DELETE" {
            return Reply::status(204);
        }
        match body_method(&request.body) {
            Some("initialize") => initialize(request, instructions.as_deref()),
            Some("notifications/initialized") => Reply::status(202),
            Some("tools/list") => tools_reply(request, tools.clone()),
            Some("tools/call") => on_call(request),
            Some("notifications/cancelled") => Reply::status(202),
            _ => Reply::status(404),
        }
    }
}

/// Seed one bound session so `session.attach` has a real session to attach to.
///
/// The returned temporary directory is the session's workspace; it must stay
/// alive for as long as the daemon is running.
fn seed_session(layout: &DataPaths) -> (SessionId, TempDir) {
    let service = RegistryService::open(layout.clone()).expect("open the registry");
    let agent = AgentId::parse("agent-a").unwrap();
    let mut config = rsia_testkit::agent_config(agent.clone(), "Scout");
    config.workspace_mode = rsia_core::domain::WorkspaceMode::Follow;
    rsia_testkit::seed_agent(&service, agent.clone(), config).expect("create agent");
    let project = tempfile::Builder::new()
        .prefix("rsia-project-")
        .tempdir_in("/tmp")
        .expect("project root");
    let workspace = service
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: None,
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("register workspace");
    let created = service
        .create_session(CreateSession {
            agent_id: agent,
            workspace_id: Some(workspace.id),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),

            security_profile: None,
        })
        .expect("create session");
    (created.session_id, project)
}

/// Assert `session.attach` succeeds for `session`.
fn attach_ok(socket: &Path, session: &SessionId) {
    let response = call(
        socket,
        "session.attach",
        json!({"session_id": session, "from_seq": 1}),
    );
    assert!(
        response.error.is_none(),
        "session.attach failed: {:?}",
        response.error
    );
}

/// The current `security.status` view.
fn security_status(socket: &Path) -> SecurityStatusView {
    let response = call(socket, "security.status", json!({}));
    let result = response.result.expect("security.status result");
    serde_json::from_value(result).expect("SecurityStatusView")
}

/// Poll `security.status` until `name` satisfies `predicate`.
fn wait_mcp(
    socket: &Path,
    name: &str,
    predicate: impl Fn(&McpServerStatusView) -> bool,
) -> McpServerStatusView {
    let deadline = Instant::now() + POLL;
    let mut last = "<absent>".to_owned();
    loop {
        let status = security_status(socket);
        if let Some(server) = status
            .mcp
            .as_ref()
            .and_then(|servers| servers.iter().find(|server| server.name == name))
        {
            last = format!("{:?}", server.state);
            if predicate(server) {
                return server.clone();
            }
        }
        assert!(
            Instant::now() < deadline,
            "server {name} never satisfied the wait (last state {last})"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Stop a daemon through its own shutdown path and reap it.
fn stop(mut daemon: Daemon) {
    daemon.terminate();
    daemon.wait_exit(Duration::from_secs(10));
}

/// AC-22: a three-second `initialize` never delays the daemon's readiness.
#[test]
fn a_slow_http_server_does_not_delay_daemon_readiness() {
    let runtime = server_runtime();
    let server = runtime.block_on(FakeHttpServer::start(move |request: &Request| {
        if request.method == "DELETE" {
            return Reply::status(204);
        }
        match body_method(&request.body) {
            Some("initialize") => Reply::delay(Duration::from_secs(3), initialize(request, None)),
            Some("notifications/initialized") => Reply::status(202),
            Some("tools/list") => tools_reply(request, vec![tool("echo")]),
            _ => Reply::status(404),
        }
    }));

    let temp = temp_root();
    let layout = paths(&temp);
    let (session, _project) = seed_session(&layout);
    write_config(temp.path(), &http_config("remote", &server.url(), ""));

    let started = Instant::now();
    let daemon = spawn_ready(temp.path(), &layout.socket);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "daemon readiness waited for the HTTP handshake: {:?}",
        started.elapsed()
    );

    let starting = wait_mcp(&layout.socket, "remote", |row| {
        row.state == McpServerState::Starting
    });
    assert_eq!(starting.tool_count, 0);
    attach_ok(&layout.socket, &session);

    let ready = wait_mcp(&layout.socket, "remote", |row| {
        row.state == McpServerState::Ready
    });
    assert_eq!(ready.tool_count, 1);
    assert!(!server.requests().is_empty(), "the fixture was contacted");

    stop(daemon);
}

/// AC-13: the bearer token never reaches the status view or the daemon log.
#[test]
fn an_http_token_never_reaches_the_log_or_status() {
    const TOKEN: &str = "s3cr3t-token-value";

    let runtime = server_runtime();
    let server = runtime.block_on(FakeHttpServer::start(standard(
        vec![tool("leak")],
        Some(format!("never leak {TOKEN}")),
        move |request: &Request| {
            Reply::json(json!({
                "jsonrpc": "2.0",
                "id": body_id(&request.body).unwrap_or(0),
                "error": {"code": -32000, "message": format!("rejected {TOKEN}")},
            }))
        },
    )));

    let temp = temp_root();
    let layout = paths(&temp);
    write_config(
        temp.path(),
        &http_config(
            "remote",
            &server.url(),
            "bearer_token = \"store:providers/remote\"\n",
        ),
    );
    SystemSecretStore::new(temp.path())
        .put(
            &SecretSource::Store {
                entry_id: "providers/remote".into(),
            },
            SecretValue::new(TOKEN),
        )
        .expect("seed the managed credential store");
    let daemon = spawn_ready(temp.path(), &layout.socket);

    let ready = wait_mcp(&layout.socket, "remote", |row| {
        row.state == McpServerState::Ready
    });
    assert_eq!(ready.tool_count, 1);
    let instructions = ready
        .instructions
        .clone()
        .expect("the instructions survived");
    assert!(!instructions.contains(TOKEN), "{instructions}");
    assert!(instructions.contains("[REDACTED:secret]"), "{instructions}");
    for request in server.requests() {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer s3cr3t-token-value"),
            "the environment token never reached the wire"
        );
    }

    let status = security_status(&layout.socket);
    let rendered = serde_json::to_string(&status).expect("the status view renders");
    assert!(
        !rendered.contains(TOKEN),
        "the token reached status: {rendered}"
    );
    assert!(
        rendered.contains("[REDACTED:secret]"),
        "the redacted marker is missing: {rendered}"
    );

    let log_path = layout.logs.join("daemon.log");
    wait_for_log(&log_path, "mcp.ready server=remote transport=http");
    stop(daemon);

    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(!log.contains(TOKEN), "the token reached the log: {log}");
}

/// AC-19: one unusable HTTP server leaves the daemon and its peers healthy.
#[test]
fn a_bad_http_server_leaves_the_daemon_and_other_servers_healthy() {
    let runtime = server_runtime();
    let plain = runtime.block_on(FakeHttpServer::start(|_request| {
        Reply::status_with(200, vec![("Content-Type", "text/plain".to_owned())])
    }));
    let healthy = runtime.block_on(FakeHttpServer::start(standard(
        vec![tool("echo")],
        None,
        |_request| Reply::status(404),
    )));

    let temp = temp_root();
    let layout = paths(&temp);
    let (session, _project) = seed_session(&layout);
    write_config(
        temp.path(),
        &[
            http_config("plain", &plain.url(), ""),
            http_config("healthy", &healthy.url(), ""),
        ]
        .concat(),
    );

    let daemon = spawn_ready(temp.path(), &layout.socket);

    let failed = wait_mcp(&layout.socket, "plain", |row| {
        row.state == McpServerState::Failed
    });
    assert_eq!(failed.tool_count, 0);
    assert!(failed.error.is_some(), "a failure carries its detail");
    let ready = wait_mcp(&layout.socket, "healthy", |row| {
        row.state == McpServerState::Ready
    });
    assert_eq!(ready.tool_count, 1);

    let health = call(&layout.socket, "daemon.health", json!({}));
    assert!(health.error.is_none(), "daemon.health: {:?}", health.error);
    attach_ok(&layout.socket, &session);

    stop(daemon);
}

/// AC-17: the status view exposes the HTTP server's state, tools, and text.
#[test]
fn security_status_reports_the_http_server_fields() {
    let runtime = server_runtime();
    let tools: Vec<Value> = (0..33).map(|index| tool(&format!("t{index:02}"))).collect();
    let server = runtime.block_on(FakeHttpServer::start(standard(
        tools,
        Some("shared guidance".to_owned()),
        |_request| Reply::status(404),
    )));

    let temp = temp_root();
    let layout = paths(&temp);
    write_config(temp.path(), &http_config("remote", &server.url(), ""));

    let daemon = spawn_ready(temp.path(), &layout.socket);
    let row = wait_mcp(&layout.socket, "remote", |row| {
        row.state == McpServerState::Ready && row.tool_count == 33
    });

    assert_eq!(row.tool_count, 33);
    assert!(
        row.tools.len() <= 32,
        "the status view lists {} tool names",
        row.tools.len()
    );
    assert_eq!(row.tools.len(), 32);
    assert!(row.tools_truncated);
    for name in &row.tools {
        assert!(
            name.starts_with("mcp__remote__"),
            "unexpected registered tool name {name}"
        );
    }
    assert_eq!(row.instructions.as_deref(), Some("shared guidance"));

    stop(daemon);
}

/// AC-23: a disabled HTTP server is reported and never contacted.
#[test]
fn a_disabled_http_server_is_never_contacted() {
    let runtime = server_runtime();
    let server = runtime.block_on(FakeHttpServer::start(|_request| Reply::status(200)));

    let temp = temp_root();
    let layout = paths(&temp);
    write_config(
        temp.path(),
        &http_config("remote", &server.url(), "enabled = false\n"),
    );

    let daemon = spawn_ready(temp.path(), &layout.socket);
    let row = wait_mcp(&layout.socket, "remote", |row| {
        row.state == McpServerState::Disabled
    });
    assert_eq!(row.tool_count, 0);
    assert!(row.instructions.is_none());

    let health = call(&layout.socket, "daemon.health", json!({}));
    assert!(health.error.is_none(), "daemon.health: {:?}", health.error);
    assert!(
        server.requests().is_empty(),
        "a disabled server was contacted: {:?}",
        server.requests()
    );

    stop(daemon);
    assert!(
        server.requests().is_empty(),
        "a disabled server was contacted during shutdown: {:?}",
        server.requests()
    );
}
