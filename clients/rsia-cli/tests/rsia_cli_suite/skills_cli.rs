#![allow(dead_code, unused_imports)]
//! `rsia skills list`: canonical names, one per line (spec 126 §6).

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::Output;

use rsia_protocol::ErrorCode;
use serde_json::json;
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

fn skills_daemon() -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("skills.list", |_, _| {
        Reply::Value(json!({"names": ["alpha", "beta"]}))
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

fn unsupported_skills_daemon() -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("skills.list", |_, _| Reply::Error {
        code: ErrorCode::NotImplemented,
        message: "skills.list is not implemented".into(),
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

async fn run_binary_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .arg("--root")
            .arg(root)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

#[tokio::test]
async fn skills_list_prints_one_name_per_line() {
    let daemon = skills_daemon();
    let out = run_binary_at(&daemon.root(), &["skills", "list"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "alpha\nbeta\n");
    let requests = daemon.daemon.requests_named("skills.list");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn skills_list_not_implemented_exits_seven() {
    let daemon = unsupported_skills_daemon();
    let out = run_binary_at(&daemon.root(), &["skills", "list"]).await;
    assert_eq!(
        out.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Exit 7 is also a handshake/version failure, so pin the intended path:
    // the daemon must have received `skills.list`, and stderr must name it.
    assert_eq!(
        daemon.daemon.requests_named("skills.list").len(),
        1,
        "no skills.list request reached the daemon"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("skills.list"), "stderr: {stderr}");
    assert!(stderr.contains("not implemented"), "stderr: {stderr}");
}

#[tokio::test]
async fn skills_list_without_a_daemon_exits_three() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_binary_at(dir.path(), &["skills", "list"]).await;
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
