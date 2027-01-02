#![allow(dead_code, unused_imports)]
//! `rsia config status`, `rsia config validate`, and `rsia config apply`
//! against a fake daemon (spec 29, spec 41).

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;
use std::process::Output;

use rsia_cli::cli::{self, Command, ConfigCommand, GlobalArgs};
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A fake daemon plus the temp root that keeps its socket alive.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

/// Start a fake daemon serving one scripted reply for `method`.
fn daemon_replying(
    method: &'static str,
    reply: impl Fn() -> Reply + Send + Sync + 'static,
) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on(method, move |_, _| reply());
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// Run a one-shot config subcommand against `daemon`, appending `--root`.
async fn run_against(daemon: &RunningDaemon, args: &[&str]) -> Output {
    let root = daemon.root();
    let root = root.to_str().expect("root").to_string();
    let mut argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    argv.push("--root".to_string());
    argv.push(root);
    let bin = BIN.to_string();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// The published status view the scripted `config.status` returns.
fn status_view() -> Value {
    json!({
        "saved": "sha256:saved",
        "applied": "sha256:applied",
        "generation": "7",
        "restart_required": true,
        "cold_paths": ["sandbox.backend"],
        "overridden_paths": ["model.default.model"],
        "error": "invalid provider url",
    })
}

/// An apply view with `generation` and `status`.
fn apply_view(generation: &str, status: &str) -> Value {
    json!({
        "generation": generation,
        "status": status,
        "cold_paths": ["sandbox.backend"],
        "overridden_paths": ["model.default.model"],
    })
}

/// The recorded params without the client's protocol-version envelope field.
fn command_params(params: &Value) -> Value {
    let mut params = params.clone();
    params
        .as_object_mut()
        .expect("object params")
        .remove("protocol_version");
    params
}

#[test]
fn config_subcommands_parse_and_reject_ndjson() {
    let default = GlobalArgs::default();
    assert_eq!(
        cli::parse_args(["config".to_string(), "status".to_string()]),
        Ok(Command::Config {
            command: Some(ConfigCommand::Status),
            connection: default.clone()
        })
    );
    assert_eq!(
        cli::parse_args(["config".to_string(), "validate".to_string()]),
        Ok(Command::Config {
            command: Some(ConfigCommand::Validate),
            connection: default.clone()
        })
    );
    assert_eq!(
        cli::parse_args(["config".to_string(), "apply".to_string()]),
        Ok(Command::Config {
            command: Some(ConfigCommand::Apply),
            connection: default.clone()
        })
    );
    assert_eq!(
        cli::parse_args([
            "config".to_string(),
            "apply".to_string(),
            "--root".to_string(),
            "/srv/rsia".to_string(),
        ]),
        Ok(Command::Config {
            command: Some(ConfigCommand::Apply),
            connection: GlobalArgs {
                root: Some("/srv/rsia".into()),
                ..GlobalArgs::default()
            }
        })
    );

    for subcommand in ["status", "validate", "apply"] {
        let error = cli::parse_args([
            "config".to_string(),
            subcommand.to_string(),
            "--ndjson".to_string(),
        ])
        .unwrap_err();
        assert_eq!(error.exit_code(), 2, "{subcommand}");
    }
}

#[tokio::test]
async fn config_status_requests_the_method_and_prints_the_publication() {
    let daemon = daemon_replying("config.status", || Reply::Value(status_view()));

    let out = run_against(&daemon, &["config", "status", "--json"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(envelope["data"]["saved"], "sha256:saved");
    assert_eq!(envelope["data"]["applied"], "sha256:applied");
    assert_eq!(envelope["data"]["generation"], "7");
    assert_eq!(envelope["data"]["restart_required"], true);
    assert_eq!(envelope["data"]["cold_paths"], json!(["sandbox.backend"]));
    assert_eq!(
        envelope["data"]["overridden_paths"],
        json!(["model.default.model"])
    );
    assert_eq!(envelope["data"]["error"], "invalid provider url");

    let requests = daemon.daemon.requests_named("config.status");
    assert_eq!(requests.len(), 1);
    assert_eq!(command_params(&requests[0].params), json!({}));
    assert_eq!(requests[0].params["protocol_version"], "1.0");

    let out = run_against(&daemon, &["config", "status"]).await;
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text,
        "saved sha256:saved\n\
         applied sha256:applied\n\
         generation 7\n\
         restart_required true\n\
         cold_paths sandbox.backend\n\
         overridden_paths model.default.model\n\
         error invalid provider url\n"
    );
}

#[tokio::test]
async fn config_status_omits_an_absent_error_line() {
    let daemon = daemon_replying("config.status", || {
        Reply::Value(json!({
            "saved": "sha256:saved",
            "applied": "sha256:applied",
            "generation": "7",
            "restart_required": false,
        }))
    });

    let out = run_against(&daemon, &["config", "status"]).await;
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text,
        "saved sha256:saved\n\
         applied sha256:applied\n\
         generation 7\n\
         restart_required false\n\
         cold_paths \n\
         overridden_paths \n"
    );
    assert!(!text.contains("error"));
}

#[tokio::test]
async fn config_validate_sends_dry_run() {
    let daemon = daemon_replying("config.apply", || {
        Reply::Value(apply_view("7", "validated"))
    });

    let out = run_against(&daemon, &["config", "validate", "--json"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(envelope["data"]["status"], "validated");
    assert_eq!(envelope["data"]["generation"], "7");

    let requests = daemon.daemon.requests_named("config.apply");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        command_params(&requests[0].params),
        json!({"dry_run": true})
    );

    let out = run_against(&daemon, &["config", "validate"]).await;
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text,
        "generation 7\nstatus validated\n\
         cold_paths sandbox.backend\noverridden_paths model.default.model\n"
    );
}

#[tokio::test]
async fn config_apply_sends_an_empty_body_and_reports_the_generation() {
    let daemon = daemon_replying("config.apply", || Reply::Value(apply_view("8", "applied")));

    let out = run_against(&daemon, &["config", "apply"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text,
        "generation 8\nstatus applied\n\
         cold_paths sandbox.backend\noverridden_paths model.default.model\n"
    );

    let requests = daemon.daemon.requests_named("config.apply");
    assert_eq!(requests.len(), 1);
    assert_eq!(command_params(&requests[0].params), json!({}));
    assert!(requests[0].params.get("content").is_none());
}

#[tokio::test]
async fn a_config_error_maps_to_exit_five_a_version_conflict_to_seven_and_a_conflict_to_six() {
    let invalid = daemon_replying("config.apply", || Reply::Error {
        code: ErrorCode::ConfigInvalid,
        message: "invalid config".to_string(),
    });
    let out = run_against(&invalid, &["config", "apply"]).await;
    assert_eq!(out.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid config"));
    assert_eq!(invalid.daemon.requests_named("config.apply").len(), 1);

    // p41 freezes `VersionConflict` at exit 7 (version incompatibility).
    let stale = daemon_replying("config.apply", || Reply::Error {
        code: ErrorCode::VersionConflict,
        message: "version conflict".to_string(),
    });
    let out = run_against(&stale, &["config", "apply"]).await;
    assert_eq!(out.status.code(), Some(7));
    assert!(String::from_utf8_lossy(&out.stderr).contains("version conflict"));
    assert_eq!(stale.daemon.requests_named("config.apply").len(), 1);

    // A genuine conflict is exit 6.
    let conflict = daemon_replying("config.apply", || Reply::Error {
        code: ErrorCode::Conflict_,
        message: "conflict".to_string(),
    });
    let out = run_against(&conflict, &["config", "apply"]).await;
    assert_eq!(out.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&out.stderr).contains("conflict"));
    assert_eq!(conflict.daemon.requests_named("config.apply").len(), 1);
}
