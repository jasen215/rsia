//! Real-binary create and list tests. The create fixture never writes files.
#![cfg(unix)]

use crate::support;
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Output;
use support::agent_create::*;

const BASE_CONFIG: &str = "# deployment\n[model]\ndefault_provider = \"moonshot\"\n[[providers]]\nprovider_id = \"moonshot\"\nbase_url = \"https://example.invalid\"\nsecret_ref = \"keychain:moonshot\"\n[[providers.models]]\nmodel = \"kimi\"\n";
const STANDARD_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";
const MINIMAL_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

#[tokio::test]
async fn create_without_workspace_uses_one_rpc_and_unbound_view() {
    let running = start();
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        running.request(),
        json!({"agent_id":"scout", "personal":false, "preset":STANDARD_PRESET_ID})
    );
    assert!(stdout(&out).contains("agent scout\nworkspace none\n"));
    assert!(
        stdout(&out)
            .contains("note no bot created; pass --bind-workspace to add a disabled feishu bot")
    );
    assert!(!running.root().join("agents").exists());
}

#[tokio::test]
async fn create_sends_optional_typed_params_and_raw_paths() {
    for (workspace, expected_id) in [
        (None, Value::Null),
        (Some("home"), json!("ws-home")),
        (Some("/raw/../project"), json!("ws-path")),
    ] {
        let running = start();
        let mut args = vec![
            "agent",
            "create",
            "scout",
            "--name",
            "小助手",
            "--provider",
            "moonshot",
            "--model",
            "kimi",
            "--json",
        ];
        if let Some(workspace) = workspace {
            args.extend(["--bind-workspace", workspace]);
        }
        let out = run_against(&running, &args).await;
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let mut expected = json!({"agent_id":"scout", "name":"小助手", "personal":false, "provider":"moonshot", "model":"kimi", "preset":STANDARD_PRESET_ID});
        if let Some(workspace) = workspace {
            expected["workspace"] = json!(workspace);
        }
        assert_eq!(running.request(), expected);
        let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(envelope["data"]["workspace_id"], expected_id);
        assert_eq!(envelope["data"]["generation"], "7");
        assert!(envelope["data"].get("soul_written").is_none());
    }
}

#[tokio::test]
async fn bound_create_renders_next_steps_and_master_note() {
    let running = start();
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("workspace ws-home\nbot scout disabled\n"));
    assert!(text.contains("note channels.feishu.enabled is false; enable it too"));
    for (index, step) in [
        "set [channels.feishu.scout].app_id",
        "set [channels.feishu.scout].app_secret_ref (default store:channels/feishu/scout)",
        "set [channels.feishu.scout].enabled = true",
        "run: rsia config apply",
    ]
    .iter()
    .enumerate()
    {
        assert!(text.contains(&format!("  {}. {step}", index + 1)), "{text}");
    }
    assert_eq!(running.request()["workspace"], "home");
}

#[tokio::test]
async fn json_has_exact_envelope_and_absolute_daemon_path() {
    let running = start();
    let out = run_against(&running, &["agent", "create", "scout", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        envelope,
        json!({"schema_version":1,"ok":true,"data":{"agent_id":"scout","workspace_id":null,"bot_id":null,"enabled":false,"generation":"7","config_path":std::path::absolute(running.config_path()).unwrap()}})
    );
    assert_eq!(running.request()["agent_id"], "scout");
}

#[tokio::test]
async fn typed_generation_and_absent_optional_fields_are_consumed() {
    let running = start_with(|_, _| {
        support::fake_daemon::Reply::Value(
            json!({"agent_id":"scout", "enabled":false, "generation":"0009", "config_path":"/daemon/config.toml", "master_disabled":false}),
        )
    });
    let out = run_against(&running, &["agent", "create", "scout", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["data"]["generation"], "0009");
    assert_eq!(envelope["data"]["config_path"], "/daemon/config.toml");
    assert!(envelope["data"]["workspace_id"].is_null());
}

#[tokio::test]
async fn unknown_provider_and_model_are_sent_to_daemon_for_validation() {
    let running = failing(ErrorCode::Validation_, "provider not configured");
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--provider",
            "unknown",
            "--model",
            "kimi",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("provider not configured"));
    assert_eq!(running.request()["provider"], "unknown");
    for args in [
        vec!["--provider", "moonshot", "--model", ""],
        vec!["--provider", "", "--model", "kimi"],
    ] {
        let running = start();
        let mut argv = vec!["agent", "create", "scout"];
        argv.extend(args);
        let out = run_against(&running, &argv).await;
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("must not be empty"));
        assert!(running.methods().is_empty());
    }
}

#[tokio::test]
async fn server_errors_preserve_mapping_and_recovery_message() {
    for (code, exit) in [
        (ErrorCode::Forbidden, 4),
        (ErrorCode::ConfigInvalid, 5),
        (ErrorCode::ConfigApplyFailed, 5),
        (ErrorCode::Conflict_, 6),
        (ErrorCode::StorageFull, 1),
        (ErrorCode::InternalError, 1),
        (ErrorCode::NotFound_, 1),
    ] {
        let message = format!("server recovery for {code:?}");
        let running = failing(code, &message);
        let out = run_against(&running, &["agent", "create", "scout", "--json"]).await;
        assert_eq!(out.status.code(), Some(exit), "{code:?}: {}", stderr(&out));
        let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(envelope["ok"], false);
        assert!(
            envelope["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&message),
            "{envelope}"
        );
        if matches!(
            code,
            ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed
        ) {
            let message = envelope["error"]["message"].as_str().unwrap();
            assert!(
                message.contains("rsia config status") && message.contains("rsia config apply")
            );
        }
        assert_eq!(running.request()["agent_id"], "scout");
    }
}

#[tokio::test]
async fn quiet_is_silent_and_root_socket_is_local_usage() {
    let running = start();
    let out = run_against(&running, &["agent", "create", "scout", "--quiet"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_eq!(running.request()["agent_id"], "scout");
    for args in [
        vec!["agent", "create", "scout", "--socket", "/x"],
        vec!["agent", "create", "scout", "--root", "/x"],
    ] {
        let out = run_against(&running, &args).await;
        assert_eq!(out.status.code(), Some(2));
        assert!(running.methods().len() <= 1);
    }
    let no_daemon = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["agent", "create", "scout", "--root", "/x", "--socket", "/x"])
        .output()
        .unwrap();
    assert_eq!(no_daemon.status.code(), Some(2));
}

#[tokio::test]
async fn daemon_unavailable_exits_three() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("sentinel"), b"unchanged").unwrap();
    let before: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "agent",
            "create",
            "scout",
            "--root",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let after: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after);
    assert_eq!(
        std::fs::read(dir.path().join("sentinel")).unwrap(),
        b"unchanged"
    );
    for name in [
        "agents",
        "USER.md",
        "workspaces",
        "drafts",
        "workspaces/workspace_list.json",
    ] {
        assert!(!dir.path().join(name).exists(), "{name}");
    }
}

// Existing list fixture is retained unchanged for list behavior.
mod list_fixture {
    use super::*;
    use support::fake_daemon::{FakeDaemon, Reply, Script};
    struct Running {
        daemon: FakeDaemon,
        _dir: tempfile::TempDir,
    }
    impl Running {
        fn root(&self) -> PathBuf {
            self.daemon.root()
        }
    }
    fn start_list(config: &str, workspaces: Value, agents: Value) -> Running {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        let mut script = Script::new();
        script.on("workspace.list", move |_, _| Reply::Value(json!({"revision":1,"page":{"items":workspaces,"next_cursor":null,"has_more":false}})));
        script.on("agent.list", move |_, _| {
            Reply::Value(json!({"items":agents,"next_cursor":null,"has_more":false}))
        });
        let daemon = script.start(dir.path());
        Running { daemon, _dir: dir }
    }
    async fn run_against(running: &Running, args: &[&str]) -> Output {
        let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        argv.extend(["--root".into(), running.root().to_str().unwrap().into()]);
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
                .args(argv)
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }
    fn stdout(output: &Output) -> String {
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
    fn workspace(handle: &str, name: &str, root: &str) -> Value {
        json!({"handle":handle,"name":name,"path":root})
    }
    fn agent(agent_id: &str, name: &str) -> Value {
        json!({"agent_id":agent_id,"name":name,"default_preset_id":STANDARD_PRESET_ID,"preset_generation":1})
    }
    fn bound_config() -> String {
        format!(
            "{BASE_CONFIG}\n[agents.agent-a]\nworkspace_mode = \"follow\"\ndefault_workspace_id = \"workspace-a\"\n"
        )
    }
    fn listed_agents() -> Value {
        json!([agent("agent-a", "Scout"), agent("agent-b", "Ops")])
    }
    fn config_path(running: &Running) -> PathBuf {
        running.root().join("config.toml")
    }
    fn assert_config_unchanged(running: &Running, expected: &str) {
        assert_eq!(
            std::fs::read_to_string(config_path(running)).unwrap(),
            expected
        );
    }
    include!("agent_cli/list.rs");
}

#[tokio::test]
async fn global_workspace_does_not_bind_an_agent() {
    let running = start();
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--workspace", "home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(running.request().get("workspace").is_none());
}

#[tokio::test]
async fn preset_and_provider_pair_are_passed_verbatim() {
    let running = start();
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--preset",
            "minimal",
            "--provider",
            "moonshot",
            "--model",
            "fast",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        running.request(),
        json!({"agent_id":"scout", "personal":false, "provider":"moonshot", "model":"fast", "preset":MINIMAL_PRESET_ID})
    );
}

#[tokio::test]
async fn unpaired_provider_and_model_are_local_usage_without_daemon() {
    for args in [
        vec!["--provider", "p"],
        vec!["--model", "m"],
        vec!["--provider", "p", "--model", ""],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut argv = vec![
            "agent",
            "create",
            "scout",
            "--root",
            dir.path().to_str().unwrap(),
        ];
        argv.extend(args);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
            .args(argv)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!dir.path().join("run").exists());
    }
}
