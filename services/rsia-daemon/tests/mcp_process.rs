//! Process- and host-level acceptance for the MCP stdio lifecycle.
//!
//! Every scenario drives the real daemon binary and the real
//! `fake-mcp-server` fixture, or the public `McpHost` against the same fixture.
//! Waits are polled with deadlines; no scenario depends on a fixed sleep, and
//! every daemon is terminated and reaped so no MCP child is orphaned.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

mod support;

use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rsia_core::config::{McpConfig, McpServerConfig};
use rsia_daemon::{DaemonLog, McpHost};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId};
use rsia_protocol::{
    AgentId, ClientId, McpServerState, McpServerStatusView, SecurityStatusView, SessionId,
};
use rsia_storage::DataPaths;
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};
use serde_json::json;
use support::{
    Daemon, call, daemon_command, paths, spawn_ready, spawn_ready_with, temp_root, wait_for_log,
};
use tempfile::TempDir;

/// The fixture binary Cargo builds for these tests.
fn fake() -> &'static str {
    support::fake_mcp_server()
}

/// The longest any status or log poll waits before failing the test.
const POLL: Duration = Duration::from_secs(10);

/// The Agent table appended to every fixture document, so the startup
/// projection keeps the seeded row.
const AGENT_TABLE: &str = "\n[agents.agent-a]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n";

/// Write `config.toml` under `root`.
fn write_config(root: &Path, servers: &str) {
    std::fs::create_dir_all(root).expect("data root");
    std::fs::write(root.join("config.toml"), format!("{servers}{AGENT_TABLE}"))
        .expect("config.toml");
}

/// One `[[mcp.servers]]` block running the fixture in `mode`.
fn server(name: &str, mode: &str, extra: &str) -> String {
    server_with_env(name, &[format!("FAKE_MCP_MODE={mode}")], extra)
}

/// One `[[mcp.servers]]` block with an explicit environment entry list.
fn server_with_env(name: &str, env_entries: &[String], extra: &str) -> String {
    let env = env_entries
        .iter()
        .map(|entry| format!("\"{entry}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[[mcp.servers]]\nname = \"{name}\"\ncommand = [\"{}\"]\ncapabilities = [\"mcp_connect\"]\nenv = [{env}]\n{extra}\n",
        fake()
    )
}

/// A `McpServerConfig` for a direct host test.
fn server_config(name: &str, mode: &str) -> McpServerConfig {
    support::fake_server_config(name, mode)
}

/// A `DaemonLog` under the layout's log directory.
fn host_log(temp: &TempDir) -> Arc<DaemonLog> {
    support::host_log(temp.path())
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

/// Poll a direct host's status view until `name` satisfies `predicate`.
async fn wait_host_state(
    host: &McpHost,
    name: &str,
    predicate: impl Fn(&McpServerStatusView) -> bool,
) -> McpServerStatusView {
    let deadline = tokio::time::Instant::now() + POLL;
    let mut last = "<absent>".to_owned();
    loop {
        let view = host.status_view().expect("status view");
        if let Some(server) = view.iter().find(|server| server.name == name) {
            last = format!("{:?}", server.state);
            if predicate(server) {
                return server.clone();
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "server {name} never satisfied the wait (last state {last})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Stop a daemon through its own shutdown path and reap it.
fn stop(mut daemon: Daemon) {
    daemon.terminate();
    daemon.wait_exit(Duration::from_secs(10));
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

/// Parse the first `mcp.spawn server=<name> pid=<pid>` line for `server`.
fn parse_spawn_pid(log: &str, server: &str) -> i32 {
    let needle = format!("server={server} ");
    for line in log.lines() {
        let Some(rest) = line.split("mcp.spawn ").nth(1) else {
            continue;
        };
        if !rest.starts_with(&needle) {
            continue;
        }
        if let Some(pid) = rest
            .split_whitespace()
            .find_map(|token| token.strip_prefix("pid="))
        {
            return pid.parse().expect("a numeric pid");
        }
    }
    panic!("no mcp.spawn line in the log: {log}");
}

/// Wait until no process remains in the process group `pid` leads.
///
/// `kill(-pgid, 0)` also succeeds while the group's members are zombies, and
/// reparented zombies outlive this assertion in environments whose pid 1 (or
/// nearest subreaper) does not reap them. Scan `/proc` instead: a member
/// counts only while it has not terminated.
fn assert_process_group_gone(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !process_group_has_live_members(pid) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "process group {pid} still exists after shutdown"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Whether any live (not yet terminated) process is in the group `pid`.
///
/// On linux this scans `/proc` instead of `kill(-pgid, 0)`, which also
/// succeeds while the group's members are zombies; reparented zombies
/// outlive the assertion in environments whose pid 1 (or nearest
/// subreaper) does not reap them. macOS reaps through launchd, so the
/// signal probe stays.
#[cfg(target_os = "linux")]
fn process_group_has_live_members(pid: i32) -> bool {
    for entry in std::fs::read_dir("/proc").expect("read /proc").flatten() {
        let Some(member) = entry
            .file_name()
            .into_string()
            .ok()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{member}/stat")) else {
            continue;
        };
        // `stat` is `pid (comm) state ppid pgrp ...`; the comm field may hold
        // spaces, so cut after its closing parenthesis.
        let Some(end) = stat.rfind(')') else { continue };
        let mut fields = stat[end + 1..].split_whitespace();
        if fields.next() == Some("Z") {
            continue;
        }
        let _ppid = fields.next();
        if fields.next().and_then(|pgrp| pgrp.parse::<i32>().ok()) == Some(pid) {
            return true;
        }
    }
    false
}

/// Whether any live (not yet terminated) process is in the group `pid`.
#[cfg(not(target_os = "linux"))]
fn process_group_has_live_members(pid: i32) -> bool {
    let group = rustix::process::Pid::from_raw(pid).expect("a live pid");
    rustix::process::test_kill_process_group(group).is_ok()
}

/// A missing executable fails only its own server and never readiness.
#[test]
fn a_missing_command_fails_only_that_server() {
    let temp = temp_root();
    let layout = paths(&temp);
    let (session, _project) = seed_session(&layout);
    write_config(
        temp.path(),
        &[
            "[[mcp.servers]]\nname = \"broken\"\ncommand = [\"/definitely/missing\"]\ncapabilities = [\"mcp_connect\"]\n".to_owned(),
            server("healthy", "normal", ""),
        ]
        .concat(),
    );

    let started = Instant::now();
    let daemon = spawn_ready(temp.path(), &layout.socket);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "daemon readiness waited for the MCP server: {:?}",
        started.elapsed()
    );

    let server = wait_mcp(&layout.socket, "broken", |server| {
        server.state == McpServerState::Failed
    });
    assert_eq!(server.tool_count, 0);
    wait_mcp(&layout.socket, "healthy", |server| {
        server.state == McpServerState::Ready
    });

    let health = call(&layout.socket, "daemon.health", json!({}));
    assert!(health.error.is_none(), "daemon.health: {:?}", health.error);
    attach_ok(&layout.socket, &session);

    let log = wait_for_log(
        &layout.logs.join("daemon.log"),
        "mcp.failed server=broken transport=stdio reason=spawn",
    );
    assert!(log.contains("reason=spawn"), "{log}");

    stop(daemon);
}

/// Only an unaccepted protocol version fails that server; a missing
/// `serverInfo` is still ready and logs `version=unknown`.
#[test]
fn a_bad_protocol_version_fails_only_that_server() {
    let temp = temp_root();
    let layout = paths(&temp);
    let servers = [
        server("old", "version-1999", ""),
        server("new", "version-2026", ""),
        server("plain", "no-server-info", ""),
    ]
    .concat();
    write_config(temp.path(), &servers);

    let daemon = spawn_ready(temp.path(), &layout.socket);

    for name in ["old", "new"] {
        let view = wait_mcp(&layout.socket, name, |server| {
            server.state == McpServerState::Failed
        });
        assert_eq!(view.tool_count, 0, "{name} must expose no tools");
    }
    let plain = wait_mcp(&layout.socket, "plain", |server| {
        server.state == McpServerState::Ready
    });
    assert_eq!(plain.tool_count, 1);

    wait_for_log(
        &layout.logs.join("daemon.log"),
        "mcp.ready server=plain transport=stdio version=unknown session=none",
    );

    stop(daemon);
}

/// Instructions reach status but never a tool description.
#[tokio::test]
async fn instructions_appear_in_status_but_not_in_tool_descriptions() {
    let temp = temp_root();
    let layout = paths(&temp);
    write_config(temp.path(), &server("instr", "instructions", ""));
    let daemon = spawn_ready(temp.path(), &layout.socket);

    let view = wait_mcp(&layout.socket, "instr", |server| {
        server.state == McpServerState::Ready
    });
    let instructions = view
        .instructions
        .clone()
        .expect("the server advertised instructions");
    assert!(!instructions.is_empty(), "instructions must not be empty");
    assert!(
        !instructions.is_ascii(),
        "the multibyte instruction text survived: {instructions}"
    );
    for tool in &view.tools {
        assert!(
            !tool.contains(&instructions),
            "tool name {tool} contains the instructions"
        );
    }

    // The same configuration through the public host: descriptions are only
    // visible on the frozen specs.
    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![server_config("instr", "instructions")],
        }),
        temp.path().to_path_buf(),
        host_log(&temp),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_host_state(&host, "instr", |server| {
        server.state == McpServerState::Ready
    })
    .await;
    let specs = host.ready_specs();
    assert!(
        !specs.is_empty(),
        "the instructions server exposes one tool"
    );
    for spec in &specs {
        assert!(
            !spec.description.contains(&instructions),
            "description leaks the instructions: {}",
            spec.description
        );
        assert!(
            !spec.description.contains("MCP instructions:"),
            "description repeats the instructions marker: {}",
            spec.description
        );
    }
    host.shutdown().await;

    stop(daemon);
}

/// A declared name that does not exist fails before any process is spawned.
#[test]
fn an_env_name_missing_at_daemon_start_fails_before_spawn() {
    let temp = temp_root();
    let layout = paths(&temp);
    let dump = temp.path().join("child-env.txt");
    let missing = format!("RSIA_MCP_MISSING_{}", std::process::id());
    write_config(
        temp.path(),
        &[
            server_with_env(
                "envtest",
                &[
                    "FAKE_MCP_MODE=normal".to_owned(),
                    format!("FAKE_MCP_ENV_OUT={}", dump.display()),
                    missing.clone(),
                ],
                "",
            ),
            server("healthy", "normal", ""),
        ]
        .concat(),
    );

    let daemon = spawn_ready(temp.path(), &layout.socket);
    wait_mcp(&layout.socket, "envtest", |server| {
        server.state == McpServerState::Failed
    });
    wait_mcp(&layout.socket, "healthy", |server| {
        server.state == McpServerState::Ready
    });

    assert!(
        !dump.exists(),
        "a server that fails environment resolution must not spawn"
    );
    let log = wait_for_log(
        &layout.logs.join("daemon.log"),
        "mcp.failed server=envtest transport=stdio reason=env",
    );
    assert!(
        log.contains(&format!(
            "mcp.env_missing server=envtest transport=stdio name={missing}"
        )),
        "{log}"
    );

    stop(daemon);
}

/// A disabled server is reported but never spawned.
#[test]
fn a_disabled_server_does_not_spawn() {
    let temp = temp_root();
    let layout = paths(&temp);
    let dump = temp.path().join("child-env.txt");
    write_config(
        temp.path(),
        &server_with_env(
            "off",
            &[
                "FAKE_MCP_MODE=env-dump".to_owned(),
                format!("FAKE_MCP_ENV_OUT={}", dump.display()),
            ],
            "enabled = false",
        ),
    );

    let daemon = spawn_ready(temp.path(), &layout.socket);
    let view = wait_mcp(&layout.socket, "off", |server| {
        server.state == McpServerState::Disabled
    });
    assert_eq!(view.tool_count, 0);
    assert!(!dump.exists(), "a disabled server must not be spawned");

    stop(daemon);
}

/// The child environment is cleared and rebuilt from baseline plus declared
/// names only.
#[test]
fn environment_is_cleared_and_only_baseline_and_declared_names_pass() {
    let temp = temp_root();
    let layout = paths(&temp);
    let dump = temp.path().join("child-env.txt");
    write_config(
        temp.path(),
        &server_with_env(
            "envtest",
            &[
                "FAKE_MCP_MODE=env-dump".to_owned(),
                format!("FAKE_MCP_ENV_OUT={}", dump.display()),
                "RSIA_EXPLICIT=yes".to_owned(),
            ],
            "",
        ),
    );

    let mut command = daemon_command(temp.path(), &layout.socket);
    command
        .env("HTTPS_PROXY", "http://proxy.invalid:3128")
        .env("RSIA_SHOULD_NOT_PASS", "leaked");
    let daemon = spawn_ready_with(command);

    wait_mcp(&layout.socket, "envtest", |server| {
        server.state == McpServerState::Ready
    });

    let text = std::fs::read_to_string(&dump).expect("the child wrote its environment");
    for name in [
        "PATH",
        "HOME",
        "HTTPS_PROXY",
        "RSIA_EXPLICIT",
        "FAKE_MCP_MODE",
    ] {
        assert!(
            text.lines()
                .any(|line| line.starts_with(&format!("{name}="))),
            "the child environment is missing {name}: {text}"
        );
    }
    assert!(
        text.lines()
            .any(|line| line == "HTTPS_PROXY=http://proxy.invalid:3128"),
        "the proxy value changed: {text}"
    );
    assert!(
        text.lines().any(|line| line == "RSIA_EXPLICIT=yes"),
        "the declared value changed: {text}"
    );
    assert!(
        !text.contains("RSIA_SHOULD_NOT_PASS"),
        "an undeclared variable passed through: {text}"
    );

    stop(daemon);
}

/// A slow handshake never delays daemon readiness or the wire.
#[test]
fn a_slow_handshake_does_not_delay_readiness() {
    let temp = temp_root();
    let layout = paths(&temp);
    let (session, _project) = seed_session(&layout);
    write_config(temp.path(), &server("sleepy", "sleep-before-handshake", ""));

    let started = Instant::now();
    let daemon = spawn_ready(temp.path(), &layout.socket);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a slow handshake delayed readiness: {:?}",
        started.elapsed()
    );

    let view = wait_mcp(&layout.socket, "sleepy", |_| true);
    assert_eq!(
        view.state,
        McpServerState::Starting,
        "the handshake is still in flight"
    );
    attach_ok(&layout.socket, &session);

    stop(daemon);
}

/// An oversized response degrades only its own server.
#[tokio::test]
async fn an_oversized_frame_turns_the_server_unavailable() {
    let temp = temp_root();
    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![
                server_config("oversized", "oversized"),
                server_config("normal", "normal"),
            ],
        }),
        temp.path().to_path_buf(),
        host_log(&temp),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_host_state(&host, "oversized", |server| {
        server.state == McpServerState::Ready
    })
    .await;
    wait_host_state(&host, "normal", |server| {
        server.state == McpServerState::Ready
    })
    .await;

    let limits = Limits::new(u64::MAX, 0);
    let cancel = CancelToken::new();
    let invocation = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("mcp.oversized.echo").expect("a valid tool id"),
        json!({}),
    );
    let ctx = CallCtx::new(None, Some(invocation.id), &limits, &cancel);
    let error = host
        .invoke(invocation, &ctx)
        .await
        .expect_err("an oversized frame must degrade the server");
    assert_eq!(error, ToolError::Degraded);

    let oversized = wait_host_state(&host, "oversized", |server| {
        server.state == McpServerState::Unavailable
    })
    .await;
    assert_eq!(oversized.state, McpServerState::Unavailable);
    let normal = wait_host_state(&host, "normal", |server| {
        server.state == McpServerState::Ready
    })
    .await;
    assert_eq!(normal.state, McpServerState::Ready);

    host.shutdown().await;
}

/// A crashed server degrades only its own tools.
#[tokio::test]
async fn a_crashed_server_does_not_affect_another_server() {
    let temp = temp_root();
    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![
                server_config("crashy", "crash-on-call"),
                server_config("normal", "normal"),
            ],
        }),
        temp.path().to_path_buf(),
        host_log(&temp),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_host_state(&host, "crashy", |server| {
        server.state == McpServerState::Ready
    })
    .await;
    wait_host_state(&host, "normal", |server| {
        server.state == McpServerState::Ready
    })
    .await;

    let limits = Limits::new(u64::MAX, 0);
    let cancel = CancelToken::new();
    let crashing = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("mcp.crashy.echo").expect("a valid tool id"),
        json!({}),
    );
    let ctx = CallCtx::new(None, Some(crashing.id), &limits, &cancel);
    let error = host
        .invoke(crashing, &ctx)
        .await
        .expect_err("a crashed server must degrade the call");
    assert_eq!(error, ToolError::Degraded);

    let echo = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("mcp.normal.echo").expect("a valid tool id"),
        json!({"text": "hello"}),
    );
    let ctx = CallCtx::new(None, Some(echo.id), &limits, &cancel);
    let result = host
        .invoke(echo, &ctx)
        .await
        .expect("the other server still answers");
    assert!(
        result.output.contains("hello"),
        "the surviving server returned {:?}",
        result.output
    );

    let crashy = wait_host_state(&host, "crashy", |server| {
        server.state == McpServerState::Unavailable
    })
    .await;
    assert_eq!(crashy.state, McpServerState::Unavailable);
    let normal = host
        .status_view()
        .expect("status view")
        .into_iter()
        .find(|server| server.name == "normal")
        .expect("the normal server is configured");
    assert_eq!(normal.state, McpServerState::Ready);

    host.shutdown().await;
}

/// Shutdown kills the whole MCP process group, and a restart reconnects.
#[test]
fn shutdown_kills_the_process_group_and_a_restart_reconnects() {
    let temp = temp_root();
    let layout = paths(&temp);
    write_config(temp.path(), &server("child", "spawn-child", ""));

    let daemon = spawn_ready(temp.path(), &layout.socket);
    wait_mcp(&layout.socket, "child", |server| {
        server.state == McpServerState::Ready
    });
    let log_path = layout.logs.join("daemon.log");
    wait_for_log(&log_path, "mcp.spawn server=child");
    let log = std::fs::read_to_string(&log_path).expect("read the log");
    let pid = parse_spawn_pid(&log, "child");

    stop(daemon);
    assert_process_group_gone(pid);

    let restarted = spawn_ready(temp.path(), &layout.socket);
    wait_mcp(&layout.socket, "child", |server| {
        server.state == McpServerState::Ready
    });
    stop(restarted);
}

/// Status carries the ready state, the frozen tools, and a killable pid.
#[test]
fn security_status_carries_the_mcp_state() {
    let temp = temp_root();
    let layout = paths(&temp);
    write_config(temp.path(), &server("normal", "normal", ""));
    let daemon = spawn_ready(temp.path(), &layout.socket);

    let view = wait_mcp(&layout.socket, "normal", |server| {
        server.state == McpServerState::Ready
    });
    assert_eq!(view.tool_count, 3);
    assert_eq!(view.tools.len(), 3);
    for tool in &view.tools {
        assert!(
            tool.starts_with("mcp__normal__"),
            "unexpected registered tool name {tool}"
        );
    }

    let log_path = layout.logs.join("daemon.log");
    wait_for_log(&log_path, "mcp.spawn server=normal");
    let log = std::fs::read_to_string(&log_path).expect("read the log");
    let pid = parse_spawn_pid(&log, "normal");

    stop(daemon);
    assert_process_group_gone(pid);
}
