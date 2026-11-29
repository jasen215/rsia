//! `rsia status`: report the daemon health and the lock record (spec 41).

use rsia_client::Client;
use rsia_protocol::DaemonHealthView;
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::{GlobalArgs, OutputMode};
use crate::commands::service;

use super::client::connect_one_shot;
use super::lock::read_lock;
use super::{CliError, success_envelope, write_json};

/// Feature 58 delivers the emergency stop; until then `security.status` is
/// called for spec compliance but `estop` reports `"unavailable"`.
const ESTOP_AVAILABLE: bool = false;

/// The fields `rsia status` reports, in text and JSON order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StatusData {
    pub root: String,
    pub socket: String,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub service: String,
    pub service_state: String,
    pub logs: String,
    pub stderr: Option<String>,
    pub protocol_version: String,
    pub uptime_ms: u64,
    pub estop: Value,
}

/// `rsia status`: print the daemon health and lock record, and return the
/// process exit code.
pub async fn run(connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;

    // Resolve the socket first so `--socket` together with `--root` is exit 2
    // before the data root is ever consulted.
    let socket = match connection.socket() {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    let root = match connection.data_root() {
        Ok(root) => root,
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    let lock = read_lock(&root);
    // The manager state is useful even when the daemon does not answer, so it
    // is read before the connection and printed on the failure path too.
    let service = service::view(&root);

    let client = match connect_one_shot(&connection).await {
        Ok(client) => client,
        Err(error) => {
            if !json {
                print_service(
                    &service.service,
                    &service.state,
                    &service.logs,
                    service.stderr.as_deref(),
                );
            }
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    let health = match daemon_health(&client).await {
        Ok(health) => health,
        Err(error) => {
            if !json {
                print_service(
                    &service.service,
                    &service.state,
                    &service.logs,
                    service.stderr.as_deref(),
                );
            }
            eprintln!("{error}");
            let _ = client.close().await;
            return error.exit_code();
        }
    };
    // Per spec `security.status` is consulted, but its result is discarded
    // until feature 58 is delivered.
    let _ = client.request("security.status", json!({})).await;
    let _ = client.close().await;

    let data = StatusData {
        root: root.display().to_string(),
        socket: socket.display().to_string(),
        pid: lock.pid,
        version: lock.version,
        service: service.service,
        service_state: service.state,
        logs: service.logs,
        stderr: service.stderr,
        protocol_version: health.protocol_version,
        uptime_ms: health.uptime_ms,
        estop: estop_value(),
    };

    if json {
        write_json(&success_envelope(json!(data)));
    } else {
        print_text(&data);
    }
    0
}

/// The estop field value: `"unavailable"` while feature 58 is absent.
#[must_use]
fn estop_value() -> Value {
    if ESTOP_AVAILABLE {
        json!(null)
    } else {
        json!("unavailable")
    }
}

/// Fetch `daemon.health`, projecting request and decode failures.
async fn daemon_health(client: &Client) -> Result<DaemonHealthView, CliError> {
    let value = client
        .request("daemon.health", json!({}))
        .await
        .map_err(CliError::from_client)?;
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid daemon.health result: {error}")))
}

/// Print one `key value` line per field.
fn print_text(data: &StatusData) {
    println!("root {}", data.root);
    println!("socket {}", data.socket);
    println!(
        "pid {}",
        data.pid
            .map_or_else(|| "null".to_string(), |pid| pid.to_string())
    );
    println!("version {}", data.version.as_deref().unwrap_or("null"));
    print_service(
        &data.service,
        &data.service_state,
        &data.logs,
        data.stderr.as_deref(),
    );
    println!("protocol_version {}", data.protocol_version);
    println!("uptime_ms {}", data.uptime_ms);
    println!("estop {}", data.estop.as_str().unwrap_or("null"));
}

/// Print the four service/log lines shared by the success and failure paths.
fn print_service(service: &str, state: &str, logs: &str, stderr: Option<&str>) {
    println!("service {service}");
    println!("service_state {state}");
    println!("logs {logs}");
    if let Some(stderr) = stderr {
        println!("stderr {stderr}");
    }
}
