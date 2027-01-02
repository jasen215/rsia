#![allow(dead_code, unused_imports)]
//! `rsia config path`: the config file location and JSON envelope (spec 41).

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::Output;

use rsia_cli::commands::config::config_file;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// Run the `rsia` binary with `args` and capture its output.
async fn run_binary(args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

#[test]
fn config_path_joins_the_data_root() {
    assert_eq!(
        config_file(Path::new("/srv/rsia")),
        PathBuf::from("/srv/rsia/config.toml")
    );
}

#[tokio::test]
async fn config_path_json_wraps_the_path() {
    let out = run_binary(&["config", "path", "--json", "--root", "/srv/rsia"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["data"]["path"], "/srv/rsia/config.toml");
}

#[tokio::test]
async fn config_path_needs_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let out = run_binary(&["config", "path", "--root", root]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let expected = dir.path().join("config.toml");
    assert_eq!(text.trim(), expected.to_str().unwrap());
}

#[tokio::test]
async fn config_path_rejects_socket_together_with_root() {
    let out = run_binary(&[
        "config",
        "path",
        "--socket",
        "/tmp/x.sock",
        "--root",
        "/srv/rsia",
    ])
    .await;
    assert_eq!(out.status.code(), Some(2));
}
