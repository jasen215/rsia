//! Host-level fixture helpers shared by the MCP transport acceptance targets.
//!
//! `tests/mcp_http.rs` and `tests/mcp_oauth.rs` both drive the public `McpHost`
//! over a temporary data root. This module holds the single copy of the
//! scaffolding they used to duplicate: configuration builders, a secret store
//! with one static token, status polling, tool invocation, and daemon-log reads.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::config::{McpConfig, McpServerConfig, McpTransportKind};
use rsia_daemon::{DaemonLog, McpHost};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId, ToolResult};
use rsia_protocol::{McpServerState, McpServerStatusView, ToolCallId};
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore, SecretValue,
};
use serde_json::Value;
use tempfile::TempDir;

/// The longest a status or log poll waits before failing the test.
pub const POLL: Duration = Duration::from_secs(10);

/// One configured HTTP server without a static token or client id.
pub fn http_server(name: &str, url: &str) -> McpServerConfig {
    McpServerConfig {
        name: name.to_owned(),
        command: Vec::new(),
        transport: Some(McpTransportKind::Http),
        url: Some(url.to_owned()),
        bearer_token: None,
        client_id: None,
        env: Vec::new(),
        cwd: None,
        enabled: true,
        enabled_tools: Vec::new(),
        disabled_tools: Vec::new(),
        capabilities: Vec::new(),
        trust_read_only_hints: false,
        timeout_ms: 30_000,
        max_output_bytes: 65_536,
    }
}

/// The same server with a `bearer_token`, so it stays on the static path.
pub fn with_static_token(mut config: McpServerConfig) -> McpServerConfig {
    config.bearer_token = Some(format!("keychain:{}", config.name));
    config
}

/// The token [`static_token_secrets`] stores for `server`.
pub const STATIC_TOKEN: &str = "s3cr3t-token-value";

/// A secret store holding one static bearer token for `server`, for the
/// static-token path.
pub fn static_token_secrets(server: &str) -> Arc<InMemorySecretStore> {
    static_token_secrets_with(server, STATIC_TOKEN)
}

/// A secret store holding `token` as `keychain:<server>`.
pub fn static_token_secrets_with(server: &str, token: &str) -> Arc<InMemorySecretStore> {
    let secrets = InMemorySecretStore::new();
    secrets.insert(
        SecretSource::Keychain {
            provider_id: server.to_owned(),
        },
        token,
    );
    Arc::new(secrets)
}

/// A secret store that fails every call with one fixed class.
#[allow(dead_code)]
pub struct ErrorSecretStore(pub SecretError);

impl SecretStore for ErrorSecretStore {
    fn get(&self, _: &SecretSource) -> Result<SecretValue, SecretError> {
        Err(self.0)
    }
    fn put(&self, _: &SecretSource, _: SecretValue) -> Result<(), SecretError> {
        Err(self.0)
    }
    fn delete(&self, _: &SecretSource) -> Result<bool, SecretError> {
        Err(self.0)
    }
    fn describe(&self, _: &SecretSource) -> Result<SecretState, SecretError> {
        Err(self.0)
    }
}

/// Insert one OAuth token bundle for `server` under `store:mcp/<server>`.
#[allow(dead_code)]
pub fn seed_oauth_token(secrets: &InMemorySecretStore, server: &str, access: &str, resource: &str) {
    let bundle = serde_json::json!({
        "version": 1,
        "access_token": access,
        "token_endpoint": "http://127.0.0.1:9/token",
        "client_id": "client-1",
        "resource": resource,
        "scopes": [],
    });
    secrets.insert(
        SecretSource::Store {
            entry_id: format!("mcp/{server}"),
        },
        bundle.to_string(),
    );
}

/// A host over a temporary data root with an active debug log.
pub fn host_with(
    servers: Vec<McpServerConfig>,
    secrets: Arc<dyn SecretStore>,
) -> (TempDir, Arc<McpHost>) {
    let temp = tempfile::Builder::new()
        .prefix("rsia-mcp-")
        .tempdir_in("/tmp")
        .expect("a temporary data root");
    let logs = temp.path().join("logs");
    std::fs::create_dir_all(&logs).expect("the log directory");
    let log = Arc::new(
        DaemonLog::open_with_level(&logs, rsia_daemon::log::LogLevel::Debug)
            .expect("the daemon log"),
    );
    let host = McpHost::new(
        Some(McpConfig { servers }),
        temp.path().to_path_buf(),
        log,
        secrets,
    );
    (temp, host)
}

/// The current status row for `name`, when the host reports one.
pub fn status_row(host: &Arc<McpHost>, name: &str) -> Option<McpServerStatusView> {
    host.status_view()?.into_iter().find(|row| row.name == name)
}

/// The current status row for `name`, failing when the host reports none.
#[allow(dead_code)]
pub fn required_status_row(host: &Arc<McpHost>, name: &str) -> McpServerStatusView {
    status_row(host, name).expect("the configured server")
}

/// Wait for `name` to reach `state`.
pub async fn wait_state(
    host: &Arc<McpHost>,
    name: &str,
    state: McpServerState,
) -> McpServerStatusView {
    let deadline = Instant::now() + POLL;
    loop {
        if let Some(row) = status_row(host, name)
            && row.state == state
        {
            return row;
        }
        assert!(Instant::now() < deadline, "{name} never reached {state:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Invoke one tool through the host.
pub async fn invoke(host: &Arc<McpHost>, id: &str, args: Value) -> Result<ToolResult, ToolError> {
    let limits = Limits::new(u64::MAX, 0);
    let cancel = CancelToken::new();
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new(id).expect("a valid tool id"),
        args,
    );
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    host.invoke(call, &ctx).await
}

/// The daemon log path for `temp`.
pub fn daemon_log_path(temp: &TempDir) -> std::path::PathBuf {
    temp.path().join("logs/daemon.log")
}

/// Poll a log file until it contains `needle`, or fail after ten seconds.
pub fn wait_for_path_log(path: &Path, needle: &str) -> String {
    let deadline = Instant::now() + POLL;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        if Instant::now() >= deadline {
            panic!("no {needle:?} in the daemon log: {text}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
