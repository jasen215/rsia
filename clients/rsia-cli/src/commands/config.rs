//! `rsia config`: print the config file location without a daemon, and
//! inspect or publish the saved/applied config through the daemon
//! (spec 29, spec 41).

use std::path::{Path, PathBuf};

use rsia_protocol::{ConfigApplyView, ConfigStatusView};
use serde_json::json;

use crate::cli::{GlobalArgs, OutputMode};

use super::client::request;
use super::envelope::CliError;
use super::{success_envelope, write_json};

/// The config file under `root`: `root/config.toml`.
#[must_use]
pub fn config_file(root: &Path) -> PathBuf {
    root.join("config.toml")
}

/// The `[cron] time_zone` default under `root`, when the file names one.
#[must_use]
pub fn cron_default_time_zone(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(config_file(root)).ok()?;
    let document = text.parse::<toml_edit::DocumentMut>().ok()?;
    document
        .as_table()
        .get("cron")?
        .get("time_zone")?
        .as_str()
        .map(str::to_owned)
}

/// Read `config.toml`, mapping a missing file to the `rsia init` hint.
pub(crate) fn read_config(root: &Path, path: &Path) -> Result<String, CliError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(missing_config(root)),
        Err(error) => Err(CliError::Io(format!(
            "cannot read {}: {error}",
            path.display()
        ))),
    }
}

/// The `rsia init` hint for a root without a deployment document.
pub(crate) fn missing_config(root: &Path) -> CliError {
    CliError::Usage(format!(
        "no config.toml under {}; run `rsia init`",
        root.display()
    ))
}

/// `rsia config path`: print the absolute config path and return the exit code.
///
/// No daemon is involved. Exit codes: 0, or 2 for `--socket` together with
/// `--root` or a data root that cannot be resolved (spec 41 §3).
pub async fn config_path(connection: GlobalArgs) -> u8 {
    // Reject `--socket` together with `--root` first, so that pair is exit 2
    // before the data root is ever consulted.
    if let Err(error) = connection.socket() {
        eprintln!("{error}");
        return error.exit_code();
    }
    let root = match connection.data_root() {
        Ok(root) => root,
        Err(error) => {
            eprintln!("{error}");
            return 2;
        }
    };
    let path = std::path::absolute(config_file(&root)).unwrap_or_else(|_| config_file(&root));

    if connection.output.mode == OutputMode::Json {
        write_json(&success_envelope(json!({ "path": path })));
    } else if !connection.output.quiet {
        println!("{}", path.display());
    }
    0
}

/// `rsia config status`: print the saved and applied publication, and return
/// the process exit code.
pub async fn status(connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    let view = match request::<ConfigStatusView>(&connection, "config.status", json!({})).await {
        Ok(view) => view,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    if json {
        write_json(&success_envelope(
            serde_json::to_value(&view).unwrap_or(serde_json::Value::Null),
        ));
    } else if !connection.output.quiet {
        print_status(&view);
    }
    0
}

/// `rsia config validate`: apply with `dry_run` and report the would-be
/// publication without changing anything, and return the process exit code.
pub async fn validate(connection: GlobalArgs) -> u8 {
    apply_params(connection, json!({ "dry_run": true })).await
}

/// `rsia config apply`: publish the saved config and report the new
/// generation, and return the process exit code.
pub async fn apply(connection: GlobalArgs) -> u8 {
    apply_params(connection, json!({})).await
}

/// Call `config.apply` with `params`, print the view, and return the exit code.
async fn apply_params(connection: GlobalArgs, params: serde_json::Value) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    let view = match request::<ConfigApplyView>(&connection, "config.apply", params).await {
        Ok(view) => view,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    if json {
        write_json(&success_envelope(
            serde_json::to_value(&view).unwrap_or(serde_json::Value::Null),
        ));
    } else if !connection.output.quiet {
        print_apply(&view);
    }
    0
}

/// Open one connection, send one request, and decode its result.
/// Print one `key value` line per status field, in the frozen order.
fn print_status(view: &ConfigStatusView) {
    println!("saved {}", view.saved);
    println!("applied {}", view.applied);
    println!("generation {}", view.generation);
    println!("restart_required {}", view.restart_required);
    println!("cold_paths {}", view.cold_paths.join(","));
    println!("overridden_paths {}", view.overridden_paths.join(","));
    if let Some(error) = &view.error {
        println!("error {error}");
    }
}

/// Print one `key value` line per apply field, in the frozen order.
fn print_apply(view: &ConfigApplyView) {
    println!("generation {}", view.generation);
    println!("status {}", apply_status_word(view.status));
    println!("cold_paths {}", view.cold_paths.join(","));
    println!("overridden_paths {}", view.overridden_paths.join(","));
}

/// The frozen `applied`/`validated` word shared by `config apply` and
/// `provider default`.
pub(crate) fn apply_status_word(status: rsia_protocol::ConfigApplyStatus) -> &'static str {
    match status {
        rsia_protocol::ConfigApplyStatus::Applied => "applied",
        rsia_protocol::ConfigApplyStatus::Validated => "validated",
    }
}
