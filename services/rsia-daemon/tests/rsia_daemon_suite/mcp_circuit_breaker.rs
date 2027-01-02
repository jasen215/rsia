//! Process-level acceptance for MCP circuit breaking and recovery (spec 55).
//!
//! Every scenario drives the public `McpHost` against the real
//! `fake-mcp-server` fixture. The tests map to the spec's acceptance matrix:
//! three failures trip `Unavailable` and schedule the first retry (AC-1), the
//! trip is isolated to one server (AC-2), calls fast-fail while tripped
//! (AC-3), recovery follows bounded backoff (AC-4), the recovered server
//! rediscovers its tools (AC-5), and both state transitions are audited
//! (AC-6).

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::config::McpConfig;
use rsia_daemon::McpHost;
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId};
use rsia_protocol::{McpServerState, ToolCallId};
use serde_json::json;
use support::{fake_server_config as server, host_log, temp_root};

/// The longest any state or log poll waits.
const POLL: Duration = Duration::from_secs(10);

/// One validated call to `id`.
fn call(id: &ToolId) -> ToolCall {
    ToolCall::new(ToolCallId::new(), id.clone(), json!({"text": "hi"}))
}

/// Poll the host's status view until `name` satisfies `predicate`.
async fn wait_state(
    host: &McpHost,
    name: &str,
    predicate: impl Fn(McpServerState) -> bool,
) -> McpServerState {
    let deadline = Instant::now() + POLL;
    let mut last = "<absent>".to_owned();
    loop {
        let view = host.status_view().expect("configured");
        if let Some(server) = view.iter().find(|server| server.name == name) {
            last = format!("{:?}", server.state);
            if predicate(server.state) {
                return server.state;
            }
        }
        assert!(
            Instant::now() < deadline,
            "server {name} never reached the expected state (last {last})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Poll `path` until it contains `needle`, or fail after [`POLL`].
///
/// The loop yields to the runtime, so it never starves the reconnect task
/// that writes the line it is waiting for.
async fn wait_for_log_text(path: &Path, needle: &str) -> String {
    let deadline = Instant::now() + POLL;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "log {path:?} never contained {needle:?}: {text}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The `delay_ms` values recorded by `mcp.retry_failed` lines for `server`.
fn retry_delays(text: &str, server: &str) -> Vec<i64> {
    let marker = format!("server={server}");
    text.lines()
        .filter(|line| line.contains("mcp.retry_failed") && line.contains(&marker))
        .filter_map(|line| {
            line.split("delay_ms=")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|value| value.parse::<i64>().ok())
        })
        .collect()
}

/// AC-1 and AC-3: three dropped calls trip the breaker, and the next call
/// fails fast without touching the transport.
#[tokio::test]
async fn three_timeouts_trip_the_breaker_and_calls_fail_fast() {
    let temp = temp_root();
    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![server("dead", "never-respond")],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    // Keep recovery out of this test: the first retry waits longer than the
    // test body.
    host.set_retry_policy(Duration::from_secs(60), Duration::from_secs(60));
    host.clone().start().await;
    wait_state(&host, "dead", |state| state == McpServerState::Ready).await;

    let limits = Limits::new(1_000, 0);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let id = ToolId::new("mcp.dead.echo").expect("a valid tool id");
    for attempt in 0..3 {
        let dropped =
            tokio::time::timeout(Duration::from_millis(100), host.invoke(call(&id), &ctx)).await;
        assert!(dropped.is_err(), "attempt {attempt} must time out");
    }

    let view = host.status_view().expect("configured");
    assert_eq!(
        view[0].state,
        McpServerState::Unavailable,
        "AC-1: three timeouts trip the breaker"
    );
    assert!(
        host.next_retry_at("dead").is_some(),
        "AC-1: the first retry is scheduled"
    );

    let started = Instant::now();
    let failed = host.invoke(call(&id), &ctx).await;
    assert!(
        matches!(failed, Err(ToolError::Degraded)),
        "AC-3: a tripped server fails fast: {failed:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(10),
        "AC-3: fast fail took {:?}",
        started.elapsed()
    );

    host.shutdown().await;
}

/// AC-2: tripping one server leaves another server's tools working.
#[tokio::test]
async fn one_tripped_server_does_not_affect_another() {
    let temp = temp_root();
    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![server("dead", "never-respond"), server("normal", "normal")],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.set_retry_policy(Duration::from_secs(60), Duration::from_secs(60));
    host.clone().start().await;
    wait_state(&host, "dead", |state| state == McpServerState::Ready).await;
    wait_state(&host, "normal", |state| state == McpServerState::Ready).await;

    let limits = Limits::new(1_000, 0);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let dead = ToolId::new("mcp.dead.echo").expect("a valid tool id");
    for _ in 0..3 {
        let _ =
            tokio::time::timeout(Duration::from_millis(100), host.invoke(call(&dead), &ctx)).await;
    }
    assert_eq!(
        wait_state(&host, "dead", |state| state == McpServerState::Unavailable).await,
        McpServerState::Unavailable
    );

    let normal = ToolId::new("mcp.normal.echo").expect("a valid tool id");
    let outcome = tokio::time::timeout(Duration::from_secs(2), host.invoke(call(&normal), &ctx))
        .await
        .expect("the healthy server answers before the deadline")
        .expect("the healthy server still answers");
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(outcome.output.contains("hi"), "{}", outcome.output);

    // The frozen table drops only the tripped server's specs.
    let names: Vec<String> = host
        .ready_specs()
        .iter()
        .map(|spec| spec.name.clone())
        .collect();
    assert!(
        !names.iter().any(|name| name.starts_with("mcp__dead__")),
        "the tripped server's tools are hidden: {names:?}"
    );
    assert!(
        names.iter().any(|name| name == "mcp__normal__echo"),
        "the healthy server keeps its tools: {names:?}"
    );

    host.shutdown().await;
}

/// AC-4, AC-5, and AC-6: bounded backoff, one recovery, tool rediscovery, and
/// both audit lines.
#[tokio::test]
async fn a_tripped_server_recovers_after_bounded_retries_and_rediscovers_tools() {
    let temp = temp_root();
    let marker = temp.path().join("crashed-once");
    let attempts = temp.path().join("attempts");
    let mut config = server("flaky", "crash-once");
    config
        .env
        .push(format!("FAKE_MCP_CRASH_MARKER={}", marker.display()));
    config
        .env
        .push(format!("FAKE_MCP_FAIL_FILE={}", attempts.display()));
    // Process 1 runs, then crashes on the call. Processes 2 and 3 fail the
    // handshake. Process 4 recovers: the crash marker already exists.
    config.env.push("FAKE_MCP_FAIL_UNTIL=3".to_owned());

    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![config],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.set_retry_policy(Duration::from_millis(20), Duration::from_millis(80));
    host.clone().start().await;
    wait_state(&host, "flaky", |state| state == McpServerState::Ready).await;

    let limits = Limits::new(1_000, 0);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let id = ToolId::new("mcp.flaky.echo").expect("a valid tool id");
    let first = host.invoke(call(&id), &ctx).await;
    assert!(
        matches!(first, Err(ToolError::Degraded)),
        "the child crashed: {first:?}"
    );

    let log_path = temp.path().join("logs/daemon.log");
    let text = wait_for_log_text(&log_path, "mcp.recovered server=flaky").await;
    assert!(
        text.contains("mcp.unavailable server=flaky"),
        "AC-6: entering Unavailable is audited: {text}"
    );
    assert!(
        text.contains("next_retry_ms=20"),
        "AC-4: the first retry uses the base delay: {text}"
    );
    let delays = retry_delays(&text, "flaky");
    assert_eq!(
        delays,
        vec![40, 80],
        "AC-4: the delay doubles to the cap: {text}"
    );
    assert!(
        text.contains("mcp.recovered server=flaky") && text.contains("tools=1"),
        "AC-5: one tool was rediscovered: {text}"
    );

    let view = host.status_view().expect("configured");
    assert_eq!(
        view[0].state,
        McpServerState::Ready,
        "AC-4: the server recovered"
    );
    assert_eq!(
        host.ready_specs().len(),
        1,
        "AC-5: the recovered tool is registered again"
    );
    let recovered = host
        .invoke(call(&id), &ctx)
        .await
        .expect("the recovered tool works");
    assert!(!recovered.is_error, "{}", recovered.output);

    host.shutdown().await;
}

/// AC-4: repeated retry failures keep the server `Unavailable` and never
/// exceed the configured ceiling.
#[tokio::test]
async fn a_server_that_keeps_failing_retries_stays_unavailable_at_the_cap() {
    let temp = temp_root();
    let attempts = temp.path().join("attempts");
    let mut config = server("flaky", "crash-once");
    config.env.push(format!(
        "FAKE_MCP_CRASH_MARKER={}",
        temp.path().join("marker").display()
    ));
    config
        .env
        .push(format!("FAKE_MCP_FAIL_FILE={}", attempts.display()));
    // Every reconnect attempt fails, so the backoff keeps growing until it
    // hits the 80 ms test ceiling.
    config.env.push("FAKE_MCP_FAIL_UNTIL=99".to_owned());

    let host = McpHost::new(
        Some(McpConfig {
            servers: vec![config],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.set_retry_policy(Duration::from_millis(20), Duration::from_millis(80));
    host.clone().start().await;
    wait_state(&host, "flaky", |state| state == McpServerState::Ready).await;

    let limits = Limits::new(1_000, 0);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let id = ToolId::new("mcp.flaky.echo").expect("a valid tool id");
    let first = host.invoke(call(&id), &ctx).await;
    assert!(matches!(first, Err(ToolError::Degraded)));

    let log_path = temp.path().join("logs/daemon.log");
    let deadline = Instant::now() + POLL;
    let text = loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if retry_delays(&text, "flaky").len() >= 4 {
            break text;
        }
        assert!(
            Instant::now() < deadline,
            "fewer than four failed retries were logged: {text}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let delays = retry_delays(&text, "flaky");
    assert_eq!(
        &delays[..3],
        &[40, 80, 80],
        "the delay doubles to the cap and stays there: {delays:?}"
    );
    assert!(
        delays.iter().all(|delay| *delay <= 80),
        "no retry exceeds the ceiling: {delays:?}"
    );
    assert_eq!(
        host.status_view().expect("configured")[0].state,
        McpServerState::Unavailable,
        "a failed retry never leaves Unavailable"
    );

    host.shutdown().await;
}
