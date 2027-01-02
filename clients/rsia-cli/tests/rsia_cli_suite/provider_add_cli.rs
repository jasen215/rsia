#![allow(dead_code, unused_imports)]
//! `rsia provider add` (spec 143.4).
//!
//! The definition bytes are inspected from the one published `config.apply`
//! candidate. The credential is inspected from the recorded `credential.put`
//! request, so no test reads or writes a real backend.

#![cfg(unix)]

use crate::support;

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use rsia_cli::cli;
use rsia_protocol::ErrorCode;
use rsia_provider::config::parse_deployment;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

const BASE_CONFIG: &str = r#"[model]
default_provider = "alpha"
default_model = "alpha-1"

[agent]
default_agent = "agent-a"

[agents.agent-a]
workspace_mode = "follow"

[[providers]]
provider_id = "alpha"
kind = "openai_compatible"
base_url = "https://alpha.test/v1"

[[providers.models]]
model = "alpha-1"
context_window = 131072
max_output_tokens = 32768
"#;

/// The same deployment with the `openai` template already authored.
const CONFIG_WITH_OPENAI: &str = r#"[model]
default_provider = "openai"
default_model = "gpt-5"

[agent]
default_agent = "agent-a"

[agents.agent-a]
workspace_mode = "follow"

[[providers]]
provider_id = "openai"
kind = "openai_compatible"
base_url = "https://api.openai.com/v1"

[[providers.models]]
model = "gpt-5"
context_window = 131072
max_output_tokens = 32768
"#;

struct Running {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl Running {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

fn models_reply(ids: &[&'static str]) -> Reply {
    let choices: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({
                "provider_id": id,
                "model": format!("{id}-1"),
                "context_window": 1024,
                "max_output_tokens": 128,
            })
        })
        .collect();
    Reply::Value(json!({
        "current": null,
        "source": "deployment_default",
        "choices": choices,
    }))
}

fn applied() -> Reply {
    Reply::Value(json!({
        "generation": "8",
        "status": "applied",
        "cold_paths": [],
        "overridden_paths": [],
    }))
}

fn applied_with(code: ErrorCode, message: &str) -> Reply {
    Reply::Error {
        code,
        message: message.to_owned(),
    }
}

fn start(
    config: &str,
    models: Vec<&'static str>,
    apply: impl Fn() -> Reply + Send + Sync + 'static,
) -> Running {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("config.models", move |_, _| models_reply(&models));
    script.on("config.apply", move |_, _| apply());
    script.on("credential.status", |_, _| {
        Reply::Value(json!({"entries": []}))
    });
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/alpha", "state": "present"}))
    });
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// `start` with a scripted `credential.put` answer.
fn start_with_put<F, P>(config: &str, models: Vec<&'static str>, apply: F, put: P) -> Running
where
    F: Fn() -> Reply + Send + Sync + 'static,
    P: Fn() -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("config.models", move |_, _| models_reply(&models));
    script.on("config.apply", move |_, _| apply());
    script.on("credential.put", move |_, _| put());
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// `start` with no `credential.put` handler: the fake answers `method_not_found`.
fn start_without_put<F>(config: &str, models: Vec<&'static str>, apply: F) -> Running
where
    F: Fn() -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("config.models", move |_, _| models_reply(&models));
    script.on("config.apply", move |_, _| apply());
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// `start` with a scripted `credential.delete` answering `removed`.
fn start_with_delete<F>(config: &str, models: Vec<&'static str>, apply: F, removed: bool) -> Running
where
    F: Fn() -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("config.models", move |_, _| models_reply(&models));
    script.on("config.apply", move |_, _| apply());
    script.on("credential.delete", move |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/alpha", "removed": removed}))
    });
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

async fn run_in(running: &Running, args: &[&str]) -> Output {
    run_in_env(running, args, &[]).await
}

async fn run_in_env(running: &Running, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut argv: Vec<String> = vec!["provider".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    argv.push("--root".into());
    argv.push(running.root().to_str().expect("root").to_string());
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(BIN);
        command.args(argv);
        for (key, value) in envs {
            command.env(key, value);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// Start a daemon whose `config.apply` answer follows `replies` in order.
fn start_with_apply_sequence(
    config: &str,
    models: Vec<&'static str>,
    replies: Vec<Reply>,
) -> Running {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
    let mut script = Script::new();
    script.on("config.models", move |_, _| models_reply(&models));
    script.on("config.apply", move |_, _| {
        queue
            .lock()
            .expect("queue")
            .pop_front()
            .unwrap_or_else(applied)
    });
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/openai", "state": "present"}))
    });
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

async fn add_in(running: &Running, args: &[&str]) -> Output {
    add_in_env(running, args, &[]).await
}

async fn add_in_env(running: &Running, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut argv: Vec<String> = vec!["add".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    run_in_env(
        running,
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        envs,
    )
    .await
}

async fn set_key_in(running: &Running, args: &[&str]) -> Output {
    set_key_in_env(running, args, &[]).await
}

async fn set_key_in_env(running: &Running, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut argv: Vec<String> = vec!["set-key".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    run_in_env(
        running,
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        envs,
    )
    .await
}

async fn set_key_with_stdin(running: &Running, args: &[&str], input: &str) -> Output {
    let mut argv: Vec<String> = vec!["provider".into(), "set-key".into()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    argv.push("--root".into());
    argv.push(running.root().to_str().expect("root").to_string());
    let input = input.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(BIN)
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rsia");
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(input.as_bytes()).expect("write stdin");
        }
        child.wait_with_output().expect("wait for rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn config_with_store_ref() -> String {
    BASE_CONFIG.replace(
        "base_url = \"https://alpha.test/v1\"",
        "base_url = \"https://alpha.test/v1\"\nsecret_ref = \"store:providers/alpha\"",
    )
}

async fn verb_in(running: &Running, verb: &str, args: &[&str]) -> Output {
    let mut argv: Vec<String> = vec![verb.to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    run_in(
        running,
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .await
}

async fn clear_key_in(running: &Running, args: &[&str]) -> Output {
    verb_in(running, "clear-key", args).await
}

async fn remove_in(running: &Running, args: &[&str]) -> Output {
    verb_in(running, "remove", args).await
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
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

#[test]
fn parses_provider_add_with_a_prompted_key() {
    assert_eq!(
        cli::parse_args(
            [
                "provider",
                "add",
                "openrouter",
                "--model",
                "kimi-k2",
                "--api-key"
            ]
            .map(String::from)
        ),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Add {
                template_id: Some("openrouter".into()),
                model: "kimi-k2".into(),
                base_url: None,
                api_key: Some(String::new()),
                from_env: None,
                no_secret: 0,
                store: 0,
                keychain: 0,
                set_default: 0,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[test]
fn parses_provider_add_with_an_inline_key_store_and_default() {
    assert_eq!(
        cli::parse_args(
            [
                "provider",
                "add",
                "openrouter",
                "--model",
                "m",
                "--api-key",
                "sk-x",
                "--store",
                "--set-default",
            ]
            .map(String::from)
        ),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Add {
                template_id: Some("openrouter".into()),
                model: "m".into(),
                base_url: None,
                api_key: Some("sk-x".into()),
                from_env: None,
                no_secret: 0,
                store: 1,
                keychain: 0,
                set_default: 1,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[test]
fn parses_provider_add_with_a_keychain_flag() {
    assert_eq!(
        cli::parse_args(
            [
                "provider",
                "add",
                "openrouter",
                "--model",
                "m",
                "--api-key",
                "sk-x",
                "--keychain",
            ]
            .map(String::from)
        ),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Add {
                template_id: Some("openrouter".into()),
                model: "m".into(),
                base_url: None,
                api_key: Some("sk-x".into()),
                from_env: None,
                no_secret: 0,
                store: 0,
                keychain: 1,
                set_default: 0,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[test]
fn rejects_two_credential_flags() {
    for extra in [
        vec!["--api-key", "sk-x", "--from-env", "K"],
        vec!["--api-key", "--no-secret"],
        vec!["--from-env", "K", "--no-secret"],
    ] {
        let mut args: Vec<String> = ["provider", "add", "openai", "--model", "m"]
            .map(String::from)
            .to_vec();
        args.extend(extra.into_iter().map(String::from));
        assert_eq!(cli::parse_args(args).unwrap_err().exit_code(), 2);
    }
}

#[test]
fn rejects_store_without_a_value_source() {
    for extra in [vec!["--store"], vec!["--no-secret", "--store"]] {
        let mut args: Vec<String> = ["provider", "add", "openai", "--model", "m"]
            .map(String::from)
            .to_vec();
        args.extend(extra.into_iter().map(String::from));
        assert_eq!(cli::parse_args(args).unwrap_err().exit_code(), 2);
    }
}

#[tokio::test]
async fn store_and_keychain_flags_are_mutually_exclusive() {
    for flags in [["--store", "--keychain"], ["--keychain", "--store"]] {
        let running = start(BASE_CONFIG, vec!["alpha"], applied);
        let mut args = vec!["openai", "--model", "m", "--api-key", "sk"];
        args.extend(flags);
        let out = add_in(&running, &args).await;
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
        assert!(running.daemon.requests_named("config.apply").is_empty());
        assert!(running.daemon.requests_named("credential.put").is_empty());
        assert_eq!(
            std::fs::read(running.root().join("config.toml")).unwrap(),
            BASE_CONFIG.as_bytes()
        );
    }
}

#[tokio::test]
async fn repeated_keychain_is_a_usage_error() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "m",
            "--api-key",
            "sk",
            "--keychain",
            "--keychain",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert!(running.daemon.requests_named("credential.put").is_empty());
    assert_eq!(
        std::fs::read(running.root().join("config.toml")).unwrap(),
        BASE_CONFIG.as_bytes()
    );
}

#[tokio::test]
async fn rejects_keychain_without_a_value_source() {
    for extra in [vec!["--keychain"], vec!["--no-secret", "--keychain"]] {
        let running = start(BASE_CONFIG, vec!["alpha"], applied);
        let mut args = vec!["openai", "--model", "m"];
        args.extend(extra);
        let out = add_in(&running, &args).await;
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
        assert!(running.daemon.requests_named("config.apply").is_empty());
        assert!(running.daemon.requests_named("credential.put").is_empty());
        assert_eq!(
            std::fs::read(running.root().join("config.toml")).unwrap(),
            BASE_CONFIG.as_bytes()
        );
    }
}

#[tokio::test]
async fn adds_a_template_provider_with_a_store_credential() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            "sk-inline",
            "--store",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "provider openai\nbase_url https://api.openai.com/v1\nmodel gpt-5\nsecret_ref store:providers/openai\ngeneration 8\nstatus applied\ncold_paths -\ndefault unchanged\nnext: rsia provider test --provider openai\n"
    );
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1, "one credential write");
    assert_eq!(puts[0].params["secret_ref"], "store:providers/openai");
    assert_eq!(puts[0].params["value"], "sk-inline");
    let content = applied_content(&running);
    let view = parse_deployment(&content, Path::new("config.toml")).unwrap();
    let added = view.provider("openai").expect("openai");
    assert_eq!(added.base_url, "https://api.openai.com/v1");
    assert_eq!(added.secret_ref.as_deref(), Some("store:providers/openai"));
    assert_eq!(added.models, vec!["gpt-5"]);
    assert!(
        content.contains("kind = \"openai_compatible\""),
        "{content}"
    );
    let parse_root = tempfile::tempdir().expect("parse root");
    std::fs::write(parse_root.path().join("config.toml"), &content).expect("write config");
    let parsed: rsia_provider::config::DeploymentConfig =
        rsia_provider::config::load_deployment(parse_root.path())
            .expect("the applied document parses");
    let added_spec = parsed
        .providers
        .iter()
        .find(|provider| provider.provider_id == "openai")
        .and_then(|provider| provider.models.first())
        .expect("the added model");
    assert_eq!(added_spec.context_window, 0);
    assert_eq!(added_spec.max_output_tokens, 0);
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        BASE_CONFIG
    );
}

#[tokio::test]
async fn add_writes_the_config_before_the_credential() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            "sk-inline",
            "--store",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let methods: Vec<String> = running
        .daemon
        .requests()
        .into_iter()
        .map(|request| request.method)
        .collect();
    let apply_at = methods
        .iter()
        .position(|method| method == "config.apply")
        .expect("a config.apply request");
    let put_at = methods
        .iter()
        .position(|method| method == "credential.put")
        .expect("a credential.put request");
    assert!(
        apply_at < put_at,
        "the definition must be published before the credential is stored: {methods:?}"
    );
}

#[tokio::test]
async fn add_store_uses_the_store_reference() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--api-key", "sk", "--store"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "store:providers/openai");
    let view = parse_deployment(&applied_content(&running), Path::new("config.toml")).unwrap();
    assert_eq!(
        view.provider("openai")
            .expect("openai")
            .secret_ref
            .as_deref(),
        Some("store:providers/openai")
    );
}

async fn assert_provider_add_credential_route(
    extra_flag: Option<&str>,
    expected_ref: &str,
    secret: &str,
) {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let mut args = vec!["openai", "--model", "gpt-5", "--api-key", secret];
    if let Some(flag) = extra_flag {
        args.push(flag);
    }
    let out = add_in(&running, &args).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert!(
        out_stdout.contains(&format!("secret_ref {expected_ref}")),
        "{out_stdout}"
    );
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], expected_ref);
    assert_eq!(puts[0].params["value"], secret);
    let applied = applied_content(&running);
    let view = parse_deployment(&applied, Path::new("config.toml")).unwrap();
    assert_eq!(
        view.provider("openai")
            .expect("openai")
            .secret_ref
            .as_deref(),
        Some(expected_ref)
    );
    let authored = std::fs::read_to_string(running.root().join("config.toml")).unwrap();
    assert!(
        !out_stdout.contains(secret),
        "the value must not appear in stdout: {out_stdout}"
    );
    assert!(
        !out_stderr.contains(secret),
        "the value must not appear in stderr: {out_stderr}"
    );
    assert!(
        !authored.contains(secret),
        "the value must not appear in authored config.toml: {authored}"
    );
    assert!(
        !applied.contains(secret),
        "the value must not appear in applied config: {applied}"
    );
}

#[tokio::test]
async fn provider_add_defaults_to_the_store() {
    assert_provider_add_credential_route(
        None,
        "store:providers/openai",
        "sk-sentinel-default-store-33-7",
    )
    .await;
}

#[tokio::test]
async fn provider_add_keychain_flag_selects_the_keychain() {
    assert_provider_add_credential_route(
        Some("--keychain"),
        "keychain:openai",
        "sk-sentinel-explicit-keychain-33-7",
    )
    .await;
}

#[tokio::test]
async fn an_existing_keychain_reference_is_not_migrated() {
    let config = BASE_CONFIG.replace(
        "base_url = \"https://alpha.test/v1\"",
        "base_url = \"https://alpha.test/v1\"\nsecret_ref = \"keychain:alpha\"",
    );
    let running = start(&config, vec!["alpha"], applied);
    let set_out = set_key_in(&running, &["alpha", "--api-key", "sk-new"]).await;
    assert_eq!(
        set_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&set_out)
    );
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "keychain:alpha");
    assert_eq!(puts[0].params["value"], "sk-new");
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        config,
        "set-key must not rewrite the authored reference"
    );

    let add_out = add_in(&running, &["openai", "--model", "gpt-5", "--api-key", "sk"]).await;
    assert_eq!(
        add_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&add_out)
    );
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 2);
    assert_eq!(puts[1].params["secret_ref"], "store:providers/openai");
    let view = parse_deployment(&applied_content(&running), Path::new("config.toml")).unwrap();
    assert_eq!(
        view.provider("alpha").expect("alpha").secret_ref.as_deref(),
        Some("keychain:alpha"),
        "the existing keychain reference must remain untouched"
    );
    assert_eq!(
        view.provider("openai")
            .expect("openai")
            .secret_ref
            .as_deref(),
        Some("store:providers/openai")
    );
}

#[tokio::test]
async fn a_store_failure_does_not_fall_back_to_the_keychain() {
    let secret = "test-store-secret-value";
    let running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::InternalError,
        message: "secret backend unavailable".to_string(),
        data: json!({"secret_ref": "store:providers/openai", "state": "unavailable"}),
    });
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--api-key", secret],
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(
        puts.len(),
        1,
        "a store failure must not fall back to a second keychain write"
    );
    assert_eq!(puts[0].params["secret_ref"], "store:providers/openai");
    let text = stderr(&out);
    assert!(text.contains("secrets/"), "{text}");
    assert!(text.contains("rsia provider remove openai"), "{text}");
    assert!(text.contains("--keychain"), "{text}");
    assert!(
        !text.contains(secret),
        "the value must not be printed: {text}"
    );

    let json_secret = "test-store-json-secret-value";
    let json_running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::InternalError,
        message: "secret backend unavailable".to_string(),
        data: json!({"secret_ref": "store:providers/openai", "state": "unavailable"}),
    });
    let json_out = add_in(
        &json_running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            json_secret,
            "--json",
        ],
    )
    .await;
    assert_eq!(
        json_out.status.code(),
        Some(3),
        "stderr: {}",
        stderr(&json_out)
    );
    let json_puts = json_running.daemon.requests_named("credential.put");
    assert_eq!(
        json_puts.len(),
        1,
        "a JSON store failure must not fall back to a second keychain write"
    );
    assert_eq!(json_puts[0].params["secret_ref"], "store:providers/openai");
    assert_eq!(json_puts[0].params["value"], json_secret);
    let json_stdout = stdout(&json_out);
    let json_stderr = stderr(&json_out);
    assert!(
        !json_stdout.contains(json_secret) && !json_stderr.contains(json_secret),
        "the value must not be printed: stdout={json_stdout} stderr={json_stderr}"
    );
    let envelope: Value =
        serde_json::from_str(&json_stdout).expect("valid JSON failure envelope on stdout");
    assert_eq!(envelope["schema_version"], 1, "{envelope}");
    assert_eq!(envelope["ok"], false, "{envelope}");
    // Assert the synthesized Unavailable JSON contract (no lost ErrorData details).
    assert_eq!(envelope["error"]["class"], "internal", "{envelope}");
    assert_eq!(envelope["error"]["code"], "", "{envelope}");
    assert_eq!(envelope["error"]["retryable"], false, "{envelope}");
    assert!(envelope["error"].get("details").is_none(), "{envelope}");
    let json_message = envelope["error"]["message"]
        .as_str()
        .expect("error.message is a string");
    assert!(json_message.contains("secrets/"), "{json_message}");
    assert!(
        json_message.contains("rsia provider remove openai"),
        "{json_message}"
    );
    assert!(json_message.contains("--keychain"), "{json_message}");
}

#[tokio::test]
async fn a_keychain_failure_does_not_fall_back_to_the_store() {
    let secret = "test-keychain-secret-value";
    let running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::InternalError,
        message: "secret backend unavailable".to_string(),
        data: json!({"secret_ref": "keychain:openai", "state": "unavailable"}),
    });
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            secret,
            "--keychain",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(
        puts.len(),
        1,
        "a keychain failure must not fall back to a second store write"
    );
    assert_eq!(puts[0].params["secret_ref"], "keychain:openai");
    let text = stderr(&out);
    assert!(text.contains("rsia provider remove openai"), "{text}");
    assert!(text.contains("--store"), "{text}");
    assert!(
        !text.contains(secret),
        "the value must not be printed: {text}"
    );
}

#[tokio::test]
async fn add_keeps_the_config_when_put_fails() {
    let running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::InternalError,
        message: "secret backend unavailable".to_string(),
        data: json!({"secret_ref": "store:providers/openai", "state": "unavailable"}),
    });
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            "sk-secret-value-123",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("secrets/"), "{text}");
    assert!(text.contains("--keychain"), "{text}");
    assert!(
        !text.contains("sk-secret-value-123"),
        "the value must not be printed: {text}"
    );
    assert_eq!(
        running.daemon.requests_named("config.apply").len(),
        1,
        "the applied definition must not be rolled back"
    );
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        BASE_CONFIG,
        "the definition lives in the daemon, not the local file"
    );
}

#[tokio::test]
async fn add_names_the_store_route_when_the_keychain_is_unavailable() {
    let running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::InternalError,
        message: "secret backend unavailable".to_string(),
        data: json!({"secret_ref": "keychain:openai", "state": "unavailable"}),
    });
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            "sk",
            "--keychain",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("rsia provider remove openai"), "{text}");
    assert!(text.contains("--store"), "{text}");
    assert!(text.contains("cannot serve this daemon"), "{text}");
    assert!(
        !text.contains("set-key"),
        "a keychain that cannot serve the daemon is not a rotation problem: {text}"
    );
    assert_eq!(
        running.daemon.requests_named("config.apply").len(),
        1,
        "the applied definition must not be rolled back"
    );
}

#[tokio::test]
async fn add_names_set_key_after_authorizing_a_denied_keychain() {
    let running = start_with_put(BASE_CONFIG, vec!["alpha"], applied, || Reply::ErrorData {
        code: ErrorCode::Forbidden,
        message: "keychain denied".to_string(),
        data: json!({"secret_ref": "keychain:openai", "state": "denied"}),
    });
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "gpt-5",
            "--api-key",
            "sk",
            "--keychain",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(4), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("rsia provider remove openai"), "{text}");
    assert!(text.contains("--store"), "{text}");
    assert!(text.contains("authorize"), "{text}");
    assert!(text.contains("security delete-generic-password"), "{text}");
    assert!(
        text.contains("rsia provider set-key openai"),
        "an authorized keychain still needs the value written: {text}"
    );
}

#[tokio::test]
async fn a_put_transport_failure_is_not_blamed_on_the_backend() {
    let running = start_without_put(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--api-key", "sk", "--store"],
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(
        text.contains("restart it with `rsia daemon restart`"),
        "{text}"
    );
    assert!(
        !text.contains("set-key") && !text.contains("fix the backend"),
        "an old daemon is not a backend problem: {text}"
    );
}

#[tokio::test]
async fn an_unreachable_daemon_fails_closed() {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), BASE_CONFIG).expect("config.toml");
    let root = dir.path().to_str().expect("root").to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .args([
                "provider",
                "add",
                "openai",
                "--model",
                "gpt-5",
                "--api-key",
                "sk",
                "--store",
                "--root",
                &root,
            ])
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        BASE_CONFIG,
        "a failed write must leave the authored document untouched"
    );
}

#[tokio::test]
async fn adds_a_custom_provider_with_a_hand_written_base_url() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "custom",
            "--model",
            "x",
            "--base-url",
            "https://gw.internal/v1",
            "--no-secret",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let content = applied_content(&running);
    let view = parse_deployment(&content, Path::new("config.toml")).unwrap();
    let added = view.provider("custom").expect("custom");
    assert_eq!(added.base_url, "https://gw.internal/v1");
    assert!(added.secret_ref.is_none());
}

#[tokio::test]
async fn a_template_base_url_can_be_overridden() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "m",
            "--base-url",
            "https://proxy.test/v1",
            "--no-secret",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        applied_content(&running).contains("base_url = \"https://proxy.test/v1\""),
        "{}",
        applied_content(&running)
    );
}

#[tokio::test]
async fn adds_the_default_pair_in_the_same_publication() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "m", "--no-secret", "--set-default"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        applied_content(&running)
            .contains("[model]\ndefault_provider = \"openai\"\ndefault_model = \"m\""),
        "{}",
        applied_content(&running)
    );
    assert!(stdout(&out).contains("default set"));
}

#[tokio::test]
async fn custom_without_a_base_url_is_exit_two_and_writes_nothing() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["custom", "--model", "x", "--no-secret"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_unknown_template_is_exit_one_and_lists_the_catalog() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["nope", "--model", "m", "--no-secret"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("openai") && text.contains("ollama"), "{text}");
}

#[tokio::test]
async fn a_missing_template_id_names_the_discovery_command() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["--model", "m", "--no-secret"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("rsia provider list --template"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn a_missing_model_is_exit_two() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["openai", "--no-secret"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_empty_model_is_exit_two() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["openai", "--model", "", "--no-secret"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_loopback_template_derives_no_credential() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["ollama", "--model", "llama3"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let content = applied_content(&running);
    let view = parse_deployment(&content, Path::new("config.toml")).unwrap();
    assert!(view.provider("ollama").unwrap().secret_ref.is_none());
    assert!(stdout(&out).contains("secret_ref -"));
}

#[tokio::test]
async fn a_remote_template_without_any_credential_is_exit_two() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(&running, &["openai", "--model", "m"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(
        text.contains("--api-key") && text.contains("--from-env") && text.contains("--no-secret"),
        "{text}"
    );
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_duplicate_local_id_is_exit_six_before_connecting() {
    let running = start(CONFIG_WITH_OPENAI, vec!["openai"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--api-key", "sk", "--store"],
    )
    .await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests().is_empty());
}

#[tokio::test]
async fn a_duplicate_daemon_id_is_exit_six() {
    let running = start(BASE_CONFIG, vec!["alpha", "openai"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--api-key", "sk", "--store"],
    )
    .await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert!(running.daemon.requests_named("credential.put").is_empty());
}

#[tokio::test]
async fn from_env_reads_the_cli_environment() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in_env(
        &running,
        &[
            "groq",
            "--model",
            "m",
            "--from-env",
            "RSIA_TEST_KEY",
            "--store",
        ],
        &[("RSIA_TEST_KEY", "sk-env")],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "store:providers/groq");
    assert_eq!(puts[0].params["value"], "sk-env");
}

#[tokio::test]
async fn an_unset_from_env_variable_is_exit_two() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "groq",
            "--model",
            "m",
            "--from-env",
            "RSIA_TEST_UNSET_PROVIDER_KEY",
            "--store",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_control_character_in_an_inline_value_is_exit_two() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "m",
            "--api-key",
            "bad\nvalue",
            "--store",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_apply_failure_writes_no_credential_and_a_retry_finishes() {
    let running = start_with_apply_sequence(
        BASE_CONFIG,
        vec!["alpha"],
        vec![
            applied_with(ErrorCode::ConfigInvalid, "providers: duplicate provider_id"),
            applied(),
        ],
    );
    let args = ["openai", "--model", "m", "--api-key", "sk", "--store"];
    let first = add_in(&running, &args).await;
    assert_eq!(first.status.code(), Some(5), "stderr: {}", stderr(&first));
    let text = stderr(&first);
    assert!(text.contains("the credential was not written"), "{text}");
    assert!(
        running.daemon.requests_named("credential.put").is_empty(),
        "a failed publication must not store the credential"
    );
    let second = add_in(&running, &args).await;
    assert_eq!(second.status.code(), Some(0), "stderr: {}", stderr(&second));
    assert_eq!(running.daemon.requests_named("config.apply").len(), 2);
    assert_eq!(running.daemon.requests_named("credential.put").len(), 1);
}

#[tokio::test]
async fn add_conflict_json_matches_the_golden() {
    let running = start(CONFIG_WITH_OPENAI, vec!["openai"], applied);
    let out = add_in(
        &running,
        &["openai", "--model", "gpt-5", "--no-secret", "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(
        stdout(&out),
        include_str!("golden/provider-add-conflict.json")
    );
}

#[test]
fn parses_provider_set_key() {
    assert_eq!(
        cli::parse_args(["provider", "set-key", "alpha", "--api-key"].map(String::from)),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::SetKey {
                provider_id: "alpha".into(),
                api_key: Some(String::new()),
                from_env: None,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[test]
fn set_key_needs_exactly_one_value_source() {
    for args in [
        vec!["provider", "set-key", "alpha"],
        vec![
            "provider",
            "set-key",
            "alpha",
            "--api-key",
            "k",
            "--from-env",
            "K",
        ],
    ] {
        assert_eq!(
            cli::parse_args(args.into_iter().map(String::from))
                .unwrap_err()
                .exit_code(),
            2
        );
    }
}

#[tokio::test]
async fn set_key_writes_through_the_daemon_from_env() {
    let config = config_with_store_ref();
    let running = start(&config, vec!["alpha"], applied);
    let out = set_key_in_env(
        &running,
        &["alpha", "--from-env", "RSIA_SET_KEY"],
        &[("RSIA_SET_KEY", "sk-env")],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let sent = running.daemon.requests_named("credential.put");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].params["value"], "sk-env");
    assert_eq!(sent[0].params["secret_ref"], "store:providers/alpha");
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        config
    );
}

#[tokio::test]
async fn set_key_rejects_an_unknown_provider() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = set_key_in(&running, &["ghost", "--api-key", "sk"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
}

#[tokio::test]
async fn set_key_rejects_a_provider_created_without_a_credential() {
    let config = format!(
        "{BASE_CONFIG}\n[[providers]]\nprovider_id = \"beta\"\nkind = \"openai_compatible\"\nbase_url = \"http://localhost:1234/v1\"\n\n[[providers.models]]\nmodel = \"b-1\"\ncontext_window = 1\nmax_output_tokens = 1\n"
    );
    let running = start(&config, vec!["alpha"], applied);
    let out = set_key_in(&running, &["beta", "--api-key", "sk"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("remove") && text.contains("add"), "{text}");
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        config
    );
}

#[tokio::test]
async fn set_key_prompts_when_the_key_flag_has_no_value() {
    let config = config_with_store_ref();
    let running = start(&config, vec!["alpha"], applied);
    let out = set_key_with_stdin(&running, &["alpha", "--api-key"], "sk-stdin\n").await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let sent = running.daemon.requests_named("credential.put");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].params["value"], "sk-stdin");
}

#[tokio::test]
async fn add_apply_failure_json_matches_the_golden() {
    let running = start(BASE_CONFIG, vec!["alpha"], || {
        applied_with(ErrorCode::ConfigInvalid, "providers: duplicate provider_id")
    });
    let out = add_in(
        &running,
        &[
            "openai",
            "--model",
            "m",
            "--api-key",
            "sk",
            "--store",
            "--json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        stdout(&out),
        include_str!("golden/provider-add-apply-failed.json")
    );
}

#[test]
fn parses_provider_clear_key() {
    assert_eq!(
        cli::parse_args(["provider", "clear-key", "alpha"].map(String::from)),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::ClearKey {
                provider_id: "alpha".into(),
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[tokio::test]
async fn clear_key_reports_removed_from_the_daemon() {
    let config = config_with_store_ref();
    let running = start_with_delete(&config, vec!["alpha"], applied, true);
    let out = clear_key_in(&running, &["alpha"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed 1"), "{}", stdout(&out));
    assert_eq!(running.daemon.requests_named("credential.delete").len(), 1);
}

#[tokio::test]
async fn clear_key_exits_one_when_nothing_exists() {
    let running = start_with_delete(BASE_CONFIG, vec!["alpha"], applied, false);
    let out = clear_key_in(&running, &["ghost"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
}

#[tokio::test]
async fn clear_key_rejects_a_malformed_id() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = clear_key_in(&running, &["Bad"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
}

#[test]
fn parses_provider_remove() {
    assert_eq!(
        cli::parse_args(["provider", "remove", "alpha"].map(String::from)),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Remove {
                provider_id: "alpha".into(),
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[tokio::test]
async fn remove_deletes_the_table_and_the_declared_credential() {
    let config = config_with_store_ref();
    let running = start_with_delete(&config, vec!["alpha"], applied, true);
    let out = remove_in(&running, &["alpha"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("generation 8") && text.contains("credentials removed 1"),
        "{text}"
    );
    let content = applied_content(&running);
    assert!(!content.contains("provider_id = \"alpha\""), "{content}");
    assert!(content.contains("[agents.agent-a]"), "{content}");
    // Only the declared reference is deleted; the keychain account is shared
    // with MCP servers, so it is not touched without a declaration.
    let deletes = running.daemon.requests_named("credential.delete");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].params["secret_ref"], "store:providers/alpha");
}

#[tokio::test]
async fn remove_without_a_credential_entry_still_succeeds() {
    let running = start_with_delete(BASE_CONFIG, vec!["alpha"], applied, false);
    let out = remove_in(&running, &["alpha"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("credentials removed 0"));
}

#[tokio::test]
async fn remove_an_unknown_provider_is_exit_one() {
    let running = start(BASE_CONFIG, vec!["alpha"], applied);
    let out = remove_in(&running, &["ghost"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_failed_remove_leaves_the_credential() {
    let config = config_with_store_ref();
    let running = start(&config, vec!["alpha"], || {
        applied_with(ErrorCode::ConfigInvalid, "providers: invalid")
    });
    let out = remove_in(&running, &["alpha"]).await;
    assert_eq!(out.status.code(), Some(5), "stderr: {}", stderr(&out));
    assert!(
        running
            .daemon
            .requests_named("credential.delete")
            .is_empty(),
        "a failed publication must not touch the credential"
    );
    assert_eq!(
        std::fs::read_to_string(running.root().join("config.toml")).unwrap(),
        config
    );
}
