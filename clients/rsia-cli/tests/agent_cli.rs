//! `rsia agent create` against a fake daemon (spec 143.1).
//!
//! Every test writes the authored `config.toml` under the fake daemon's root,
//! runs the real binary with `--root`, then asserts the candidate published
//! through `config.apply` and the calls made along the way.

#![cfg(unix)]

mod support;

use std::path::PathBuf;
use std::process::Output;

use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const STANDARD_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";
const MINIMAL_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

/// A deployment document with one provider and one model.
const BASE_CONFIG: &str = "\
# deployment
[model]
default_provider = \"moonshot\"

[[providers]]
provider_id = \"moonshot\"
base_url = \"https://example.invalid\"
secret_ref = \"keychain:moonshot\"

[[providers.models]]
model = \"kimi\"
";

/// A fake daemon plus the temp root that keeps its socket alive.
struct Running {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl Running {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }

    fn config_path(&self) -> PathBuf {
        self.root().join("config.toml")
    }
}

/// Start a fake daemon with `config` written under its root, serving
/// `workspaces` for `workspace.list` and `agents` for `agent.list`.
fn start(config: &str, workspaces: Value, agents: Value) -> Running {
    start_with_apply(config, workspaces, agents, || {
        Reply::Value(json!({
            "generation": "7",
            "status": "applied",
            "cold_paths": [],
            "overridden_paths": [],
        }))
    })
}

/// Like [`start`], but `config.apply` uses `apply` as its reply.
fn start_with_apply<F>(config: &str, workspaces: Value, agents: Value, apply: F) -> Running
where
    F: Fn() -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("workspace.list", move |_, _| {
        Reply::Value(json!({
            "revision": 1,
            "page": { "items": workspaces, "next_cursor": null, "has_more": false },
        }))
    });
    script.on("agent.list", move |_, _| {
        Reply::Value(json!({
            "items": agents,
            "next_cursor": null,
            "has_more": false,
        }))
    });
    script.on("config.apply", move |_, _| apply());
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// Run `rsia agent ...` against `running`, appending `--root`.
async fn run_against(running: &Running, args: &[&str]) -> Output {
    run_against_env(running, args, &[]).await
}

/// Like [`run_against`], but with extra environment variables.
async fn run_against_env(running: &Running, args: &[&str], env: &[(&str, &str)]) -> Output {
    let root = running.root().to_str().expect("root").to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--root".to_string());
    argv.push(root);
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    let bin = BIN.to_string();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(bin);
        command.args(argv);
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn workspace(handle: &str, name: &str, root: &str) -> Value {
    json!({
        "handle": handle,
        "name": name,
        "roots": [{ "path": root, "mode": "rw", "primary": true }],
    })
}

fn agent(agent_id: &str, name: &str) -> Value {
    json!({
        "agent_id": agent_id,
        "name": name,
        "default_preset_id": STANDARD_PRESET_ID,
        "preset_generation": 1,
    })
}

/// The one `config.apply` candidate content.
fn applied_content(running: &Running) -> String {
    let requests = running.daemon.requests_named("config.apply");
    assert_eq!(requests.len(), 1, "exactly one publication");
    requests[0].params["content"]
        .as_str()
        .expect("content is a string")
        .to_string()
}

/// The config file still holds exactly `expected`.
fn assert_config_unchanged(running: &Running, expected: &str) {
    assert_eq!(
        std::fs::read_to_string(running.config_path()).expect("config.toml"),
        expected
    );
}

#[tokio::test]
async fn create_without_workspace_writes_only_the_agent_table() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(content.contains("[agents.scout]"), "{content}");
    assert!(content.contains("workspace_mode = \"follow\""), "{content}");
    assert!(
        content.contains(&format!("default_preset_id = \"{STANDARD_PRESET_ID}\"")),
        "{content}"
    );
    assert!(!content.contains("name ="), "{content}");
    assert!(!content.contains("default_workspace_id"), "{content}");
    assert!(!content.contains("[channels.feishu"), "{content}");
    assert!(content.starts_with(BASE_CONFIG), "{content}");

    let text = stdout(&out);
    assert!(text.contains("agent scout"), "{text}");
    assert!(text.contains("workspace none"), "{text}");
    assert!(
        text.contains("note no bot created; pass --bind-workspace to add a disabled feishu bot"),
        "{text}"
    );
    assert!(!text.lines().any(|line| line.starts_with("bot ")), "{text}");
    assert!(!text.contains("next:"), "{text}");

    assert!(!running.root().join("agents").exists());
}

#[tokio::test]
async fn create_with_name_writes_the_optional_name() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--name", "Scout Two"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(content.contains("name = \"Scout Two\""), "{content}");
}

#[tokio::test]
async fn create_with_workspace_writes_the_bot_skeleton() {
    let config = format!("{BASE_CONFIG}\n[channels.feishu]\nenabled = false\n");
    let running = start(
        &config,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(
        content.contains("default_workspace_id = \"ws-home\""),
        "{content}"
    );
    assert!(content.contains("[channels.feishu.scout]"), "{content}");
    for key in [
        "enabled = false",
        "agent_id = \"scout\"",
        "workspace_id = \"ws-home\"",
        "app_id = \"replace-me-scout\"",
        "app_secret_ref = \"keychain:channel-feishu-scout\"",
    ] {
        assert!(content.contains(key), "missing {key}:\n{content}");
    }

    let text = stdout(&out);
    assert!(text.contains("workspace ws-home"), "{text}");
    assert!(text.contains("bot scout disabled"), "{text}");
    assert!(
        text.contains("note channels.feishu.enabled is false; enable it too"),
        "{text}"
    );
    assert!(text.contains("next:"), "{text}");
    assert!(
        text.contains("  1. set [channels.feishu.scout].app_id"),
        "{text}"
    );
    assert!(
        text.contains(
            "  2. set [channels.feishu.scout].app_secret_ref (default keychain:channel-feishu-scout)"
        ),
        "{text}"
    );
    assert!(
        text.contains("  3. set [channels.feishu.scout].enabled = true"),
        "{text}"
    );
    assert!(text.contains("  4. run: rsia config apply"), "{text}");
}

#[tokio::test]
async fn omitting_workspace_never_calls_workspace_list() {
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        running.daemon.requests_named("workspace.list").is_empty(),
        "workspace.list must not be called without --bind-workspace"
    );
    assert_eq!(running.daemon.requests_named("agent.list").len(), 1);
}

#[tokio::test]
async fn an_unknown_workspace_is_a_usage_error() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "nope"],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("unknown workspace handle"),
        "{}",
        stderr(&out)
    );
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_config_unchanged(&running, BASE_CONFIG);
}

#[tokio::test]
async fn a_relative_workspace_path_is_a_usage_error() {
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "project"],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_ambiguous_workspace_name_is_a_conflict() {
    let running = start(
        BASE_CONFIG,
        json!([
            workspace("ws-a", "Home", "/a"),
            workspace("ws-b", "HOME", "/b"),
        ]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_second_create_is_a_conflict_without_applying() {
    let config = format!("{BASE_CONFIG}\n[agents.scout]\nworkspace_mode = \"follow\"\n");
    let running = start(&config, json!([]), json!([]));
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert!(running.daemon.requests_named("agent.list").is_empty());
    assert_config_unchanged(&running, &config);
}

#[tokio::test]
async fn a_daemon_side_name_conflict_is_a_conflict_without_applying() {
    let running = start(BASE_CONFIG, json!([]), json!([agent("other", "Scout")]));
    let out = run_against(&running, &["agent", "create", "scout", "--name", "scout"]).await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert!(
        running.daemon.requests_named("config.apply").is_empty(),
        "the daemon-side re-check must stop before applying"
    );
}

#[tokio::test]
async fn an_apply_failure_points_at_config_apply_and_says_rerun_will_not_help() {
    let running = start_with_apply(BASE_CONFIG, json!([]), json!([]), || Reply::Error {
        code: ErrorCode::ConfigApplyFailed,
        message: "config apply failed".into(),
    });
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(5), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("Agent was not created"), "{text}");
    assert!(text.contains("rsia config status"), "{text}");
    assert!(text.contains("rsia config apply"), "{text}");
    assert!(text.contains("re-running"), "{text}");
    assert!(text.contains("[agents.scout]"), "{text}");
}

#[tokio::test]
async fn json_reports_null_workspace_and_bot_when_unbound() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(&running, &["agent", "create", "scout", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(envelope["ok"], true);
    let data = &envelope["data"];
    assert_eq!(data["agent_id"], "scout");
    assert_eq!(data["workspace_id"], Value::Null);
    assert_eq!(data["bot_id"], Value::Null);
    assert_eq!(data["enabled"], false);
    assert_eq!(data["generation"], "7");
    assert_eq!(
        data["config_path"].as_str().expect("config_path"),
        std::path::absolute(running.config_path())
            .expect("absolute")
            .to_str()
            .expect("utf8")
    );
}

#[tokio::test]
async fn a_non_ascii_name_keeps_the_slug_bot_id() {
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--name",
            "小助手",
            "--bind-workspace",
            "ws-home",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(content.contains("[channels.feishu.scout]"), "{content}");
    assert!(content.contains("name = \"小助手\""), "{content}");
    assert!(
        stdout(&out).contains("bot scout disabled"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test]
async fn a_long_id_truncates_the_bot_id() {
    let id = "a".repeat(64);
    let expected_bot = "a".repeat(32);
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", &id, "--bind-workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(
        content.contains(&format!("[channels.feishu.{expected_bot}]")),
        "{content}"
    );
    assert!(
        stdout(&out).contains(&format!("bot {expected_bot} disabled")),
        "{}",
        stdout(&out)
    );
}

#[tokio::test]
async fn an_occupied_bot_id_gets_a_suffix() {
    let config = format!("{BASE_CONFIG}\n[channels.feishu.scout]\nenabled = false\n");
    let running = start(
        &config,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(content.contains("[channels.feishu.scout-2]"), "{content}");
    assert!(
        stdout(&out).contains("bot scout-2 disabled"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test]
async fn preset_defaults_to_standard_and_accepts_minimal() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(&running, &["agent", "create", "scout"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        applied_content(&running)
            .contains(&format!("default_preset_id = \"{STANDARD_PRESET_ID}\"")),
        "{}",
        applied_content(&running)
    );

    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--preset", "minimal"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        applied_content(&running).contains(&format!("default_preset_id = \"{MINIMAL_PRESET_ID}\"")),
        "{}",
        applied_content(&running)
    );
}

#[tokio::test]
async fn an_unknown_preset_writes_nothing() {
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(&running, &["agent", "create", "scout", "--preset", "bogus"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert!(running.daemon.requests_named("agent.list").is_empty());
    assert_config_unchanged(&running, BASE_CONFIG);
}

#[tokio::test]
async fn provider_and_model_must_exist_in_the_deployment() {
    for args in [
        vec!["--provider", "unknown", "--model", "kimi"],
        vec!["--provider", "moonshot", "--model", "unknown"],
        vec!["--provider", "", "--model", "kimi"],
        vec!["--provider", "moonshot", "--model", ""],
    ] {
        let running = start(BASE_CONFIG, json!([]), json!([]));
        let mut argv = vec!["agent", "create", "scout"];
        argv.extend(args.iter().copied());
        let out = run_against(&running, &argv).await;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            running.daemon.requests_named("config.apply").is_empty(),
            "{args:?}"
        );
        assert_config_unchanged(&running, BASE_CONFIG);
    }

    // The valid pair is written as an inline model table.
    let running = start(BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--provider",
            "moonshot",
            "--model",
            "kimi",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        applied_content(&running)
            .contains("model = { provider_id = \"moonshot\", model = \"kimi\" }"),
        "{}",
        applied_content(&running)
    );
}

#[tokio::test]
async fn agent_scaffolding_emits_only_the_secret_reference() {
    // `agent create` does not read a secret; it writes the bot's derived
    // `keychain:` reference. Only that reference may reach the output.
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert!(
        content.contains("app_secret_ref = \"keychain:channel-feishu-scout\""),
        "{content}"
    );
}

/// The deployment document used by the `agent list` tests: only `agent-a` is
/// bound to a Workspace, and `agent-b` is deliberately left unbound.
fn bound_config() -> String {
    format!(
        "{BASE_CONFIG}\n[agents.agent-a]\nworkspace_mode = \"follow\"\ndefault_workspace_id = \"workspace-a\"\n"
    )
}

fn listed_agents() -> Value {
    json!([agent("agent-a", "Scout"), agent("agent-b", "Ops")])
}

#[tokio::test]
async fn list_prints_each_agent_id_and_name() {
    let running = start(BASE_CONFIG, json!([]), listed_agents());
    let out = run_against(&running, &["agent", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "agent-a Scout\nagent-b Ops\n");

    let quiet = run_against(&running, &["agent", "list", "--quiet"]).await;
    assert_eq!(quiet.status.code(), Some(0), "stderr: {}", stderr(&quiet));
    assert_eq!(stdout(&quiet), "");

    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_config_unchanged(&running, BASE_CONFIG);
}

#[tokio::test]
async fn global_workspace_does_not_bind_an_agent() {
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        running.daemon.requests_named("workspace.list").is_empty(),
        "a session workspace must not be resolved as an Agent binding"
    );
    let content = applied_content(&running);
    assert!(!content.contains("default_workspace_id"), "{content}");
    assert!(!content.contains("[channels.feishu"), "{content}");
}

#[tokio::test]
async fn global_workspace_does_not_filter_agent_list() {
    let running = start(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(&running, &["agent", "list", "--workspace", "workspace-a"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("workspace.list").is_empty());
    assert!(stdout(&out).contains("agent-a Scout"), "{}", stdout(&out));
    assert!(stdout(&out).contains("agent-b Ops"), "{}", stdout(&out));
}

#[tokio::test]
async fn workspace_filter_uses_the_agent_default_binding() {
    let running = start(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "agent-a Scout\n");
    assert_eq!(running.daemon.requests_named("workspace.list").len(), 1);

    // The same binding also resolves by display name.
    let by_name = run_against(&running, &["agent", "list", "--bind-workspace", "alpha"]).await;
    assert_eq!(
        by_name.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&by_name)
    );
    assert_eq!(stdout(&by_name), "agent-a Scout\n");
}

#[tokio::test]
async fn workspace_filter_excludes_an_unbound_agent() {
    let running = start(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("agent-b"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("Ops"), "{}", stdout(&out));
}

#[tokio::test]
async fn workspace_filter_rejects_an_unknown_handle() {
    let running = start(&bound_config(), json!([]), listed_agents());
    let out = run_against(&running, &["agent", "list", "--bind-workspace", "nope"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("rsia workspace add"),
        "{}",
        stderr(&out)
    );
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_eq!(stdout(&out), "");
}

#[tokio::test]
async fn list_json_keeps_the_agent_list_page_shape() {
    let running = start(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a", "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(envelope["ok"], true);
    let data = &envelope["data"];
    let items = data["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["agent_id"], "agent-a");
    assert_eq!(items[0]["name"], "Scout");
    assert!(items[0].get("default_preset_id").is_some());
    assert!(items[0].get("preset_generation").is_some());
    assert!(data["next_cursor"].is_null());
    assert_eq!(data["has_more"], false);

    // Unfiltered JSON is the merged page with both agents.
    let all = run_against(&running, &["agent", "list", "--json"]).await;
    assert_eq!(all.status.code(), Some(0), "stderr: {}", stderr(&all));
    let envelope: Value = serde_json::from_slice(&all.stdout).expect("json stdout");
    let items = envelope["data"]["items"].as_array().expect("items array");
    assert_eq!(items.len(), 2);
}

#[tokio::test]
async fn create_omits_the_master_switch_note_when_enabled_is_true() {
    let config = format!("{BASE_CONFIG}\n[channels.feishu]\nenabled = true\n");
    let running = start(
        &config,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains("channels.feishu.enabled is false"), "{text}");

    // A missing switch is also not reported as disabled.
    let running = start(
        BASE_CONFIG,
        json!([workspace("ws-home", "Home", "/home/user/project")]),
        json!([]),
    );
    let out = run_against(
        &running,
        &["agent", "create", "scout", "--bind-workspace", "ws-home"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains("channels.feishu.enabled is false"), "{text}");
}

/// A deployment document with one alias, its provider, and one unrelated provider.
const ALIAS_BASE_CONFIG: &str = "\
[model_aliases.fast]
provider_id = \"moonshot\"
model = \"kimi\"

# deployment
[model]
default_provider = \"moonshot\"

[[providers]]
provider_id = \"moonshot\"
base_url = \"https://example.invalid\"
secret_ref = \"keychain:moonshot\"

[[providers.models]]
model = \"kimi\"

[[providers]]
provider_id = \"other\"
base_url = \"https://other.invalid\"

[[providers.models]]
model = \"other-model\"
";

#[tokio::test]
async fn an_alias_is_written_as_the_concrete_model() {
    let running = start(ALIAS_BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--provider",
            "moonshot",
            "--model",
            "fast",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let applied = applied_content(&running);
    assert!(
        applied.contains("model = { provider_id = \"moonshot\", model = \"kimi\" }"),
        "{applied}"
    );
    assert!(
        !applied.contains("model = \"fast\""),
        "the agent table never stores the alias: {applied}"
    );
    assert!(
        applied.contains("[model_aliases.fast]"),
        "the alias table is preserved: {applied}"
    );
}

#[tokio::test]
async fn an_alias_for_another_provider_is_exit_two() {
    let running = start(ALIAS_BASE_CONFIG, json!([]), json!([]));
    let out = run_against(
        &running,
        &[
            "agent",
            "create",
            "scout",
            "--provider",
            "other",
            "--model",
            "fast",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("targets provider"),
        "the mismatch branch must be named: {}",
        stderr(&out)
    );
    assert!(running.daemon.requests_named("config.apply").is_empty());
}
