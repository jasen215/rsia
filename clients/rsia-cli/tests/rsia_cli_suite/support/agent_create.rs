//! Real-binary create tests with a daemon that returns, but never authors, a view.
use std::path::PathBuf;
use std::process::Output;

use rsia_protocol::ErrorCode;
use serde_json::{Value, json};

use super::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

pub struct Running {
    pub daemon: FakeDaemon,
    dir: tempfile::TempDir,
}

impl Running {
    pub fn root(&self) -> PathBuf {
        self.daemon.root()
    }

    pub fn methods(&self) -> Vec<String> {
        self.daemon
            .requests()
            .into_iter()
            .filter(|request| {
                !matches!(
                    request.method.as_str(),
                    "daemon.capabilities" | "client.capabilities"
                )
            })
            .map(|request| request.method)
            .collect()
    }

    pub fn request(&self) -> Value {
        assert_eq!(self.methods(), ["agent.create"]);
        let mut params = self.daemon.requests_named("agent.create")[0].params.clone();
        assert_eq!(
            params.as_object_mut().unwrap().remove("protocol_version"),
            Some(json!("1.0"))
        );
        params
    }

    pub fn config_path(&self) -> PathBuf {
        self.root().join("config.toml")
    }
}

pub fn start() -> Running {
    start_with(|params, root| {
        let id = params["agent_id"].as_str().expect("agent_id");
        let personal = params["personal"].as_bool().expect("personal");
        let workspace = params["workspace"].as_str();
        let bound = personal || workspace.is_some();
        let mut view = json!({
            "agent_id": id,
            "workspace_id": if personal { Some(id) } else if workspace == Some("home") { Some("ws-home") } else { workspace.map(|_| "ws-path") },
            "bot_id": bound.then_some(id),
            "enabled": false,
            "generation": "7",
            "config_path": root.join("config.toml").display().to_string(),
            "master_disabled": bound,
        });
        if personal {
            view["soul_written"] = json!(true);
        }
        Reply::Value(
            serde_json::to_value(
                serde_json::from_value::<rsia_protocol::AgentCreateView>(view).unwrap(),
            )
            .unwrap(),
        )
    })
}

pub fn start_with<F>(handler: F) -> Running
where
    F: Fn(&Value, &std::path::Path) -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), "daemon-owned fixture\n").unwrap();
    let root = dir.path().to_path_buf();
    let mut script = Script::new();
    script.on("agent.create", move |request, _| {
        handler(&request.params, &root)
    });
    let daemon = script.start(dir.path());
    Running { daemon, dir }
}

pub fn failing(code: ErrorCode, message: &str) -> Running {
    let mut script = Script::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "daemon-owned fixture\n").unwrap();
    let mut message = message.to_string();
    if matches!(
        code,
        ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed
    ) {
        message.push_str("; config unchanged; run `rsia config status` and `rsia config apply`");
    }
    script.on("agent.create", move |_, _| Reply::Error {
        code,
        message: message.clone(),
    });
    let daemon = script.start(dir.path());
    Running { daemon, dir }
}

pub async fn run_against(running: &Running, args: &[&str]) -> Output {
    run_against_env(running, args, &[]).await
}

pub async fn run_against_env(running: &Running, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.extend(["--root".into(), running.root().to_str().unwrap().into()]);
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(BIN);
        command.args(argv);
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .unwrap()
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
