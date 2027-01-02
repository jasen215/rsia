#![allow(dead_code, unused_imports)]
//! `rsia mcp set-key|clear-key|logout` (specs 33.5 and 33.6).
//!
//! Credential writes are daemon methods only: every case drives the real
//! binary against a scripted daemon and asserts the exact `credential.put` /
//! `credential.delete` requests. No test touches a real keychain or the local
//! secret store, and no test expects a value in stdout, stderr, JSON, or a
//! local file.

#![cfg(unix)]

use crate::support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rsia_cli::cli::{self, McpCommand};
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A bearer that names the store entry the command owns.
const STORE_BEARER: &str = "[mcp.servers.github]\nurl = \"https://github.test/mcp\"\nbearer_token = \"store:providers/github\"\n";

fn parsed(args: &[&str]) -> McpCommand {
    match cli::parse_args(args.iter().map(|arg| (*arg).to_string())) {
        Ok(cli::Command::Mcp { command, .. }) => command,
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn parse_mcp_set_key_accepts_one_capture_source() {
    assert_eq!(
        parsed(&["mcp", "set-key", "github", "--value", "tok"]),
        McpCommand::SetKey {
            server: "github".into(),
            value: Some("tok".into()),
            from_env: None,
        }
    );
    assert_eq!(
        parsed(&["mcp", "set-key", "github", "--from-env", "GITHUB_TOKEN"]),
        McpCommand::SetKey {
            server: "github".into(),
            value: None,
            from_env: Some("GITHUB_TOKEN".into()),
        }
    );
}

#[test]
fn parse_mcp_set_key_rejects_two_capture_sources() {
    let error = cli::parse_args(
        [
            "mcp",
            "set-key",
            "github",
            "--value",
            "tok",
            "--from-env",
            "OTHER",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .unwrap_err();
    assert!(error.to_string().contains("mutually exclusive"), "{error}");
}

#[test]
fn mcp_debug_redacts_the_inline_value() {
    let command = McpCommand::SetKey {
        server: "github".into(),
        value: Some("supersecret-token".into()),
        from_env: None,
    };
    let rendered = format!("{command:?}");
    assert!(!rendered.contains("supersecret-token"), "{rendered}");
}

/// A fake daemon plus the temp root that keeps its socket alive.
struct Running {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl Running {
    /// Start a daemon whose root holds `config` and which answers `script`.
    fn start(config: &str, script: Script) -> Self {
        let dir = tempfile::tempdir().expect("temp root");
        std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");
        let daemon = script.start(dir.path());
        Self { daemon, _dir: dir }
    }

    fn root(&self) -> PathBuf {
        self.daemon.root()
    }

    async fn run(&self, args: &[&str]) -> Output {
        run_at(&self.root(), args).await
    }

    async fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        run_at_env(&self.root(), args, env).await
    }

    async fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        run_with_stdin(&self.root(), args, input).await
    }
}

async fn run_at(root: &Path, args: &[&str]) -> Output {
    run_at_env(root, args, &[]).await
}

async fn run_at_env(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let root = root.to_path_buf();
    let argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut argv = argv;
        argv.extend(["--root".to_string(), root.display().to_string()]);
        let mut command = Command::new(BIN);
        command.args(argv);
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

async fn run_with_stdin(root: &Path, args: &[&str], input: &str) -> Output {
    let root = root.to_path_buf();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.extend(["--root".to_string(), root.display().to_string()]);
    let input = input.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(BIN)
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rsia");
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait rsia")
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

fn removed_reply(secret_ref: &'static str, removed: bool) -> Reply {
    Reply::Value(json!({"secret_ref": secret_ref, "removed": removed}))
}

/// Whether any file under `dir` contains `needle`.
fn tree_contains(dir: &Path, needle: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if tree_contains(&path, needle) {
                return true;
            }
        } else if let Ok(bytes) = std::fs::read(&path)
            && String::from_utf8_lossy(&bytes).contains(needle)
        {
            return true;
        }
    }
    false
}

/// The `secret_ref` of every recorded request, in wire order.
fn requested_refs(daemon: &FakeDaemon, method: &str) -> Vec<String> {
    daemon
        .requests_named(method)
        .into_iter()
        .map(|request| {
            request.params["secret_ref"]
                .as_str()
                .expect("a secret_ref")
                .to_string()
        })
        .collect()
}

#[tokio::test]
async fn set_key_sends_one_put_and_never_writes_the_value_locally() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/github", "state": "present"}))
    });
    let running = Running::start(STORE_BEARER, script);
    let value = "first-token-p336";

    let out = running
        .run(&["mcp", "set-key", "github", "--value", value])
        .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert!(
        printed.contains("secret_ref = store:providers/github"),
        "{printed}"
    );
    assert!(!printed.contains(value), "{printed}");
    assert!(!stderr(&out).contains(value));

    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1, "one daemon write");
    assert_eq!(puts[0].params["secret_ref"], "store:providers/github");
    assert_eq!(puts[0].params["value"], value);
    assert!(
        !tree_contains(&running.root(), value),
        "the value must not land in a local file"
    );
}

#[tokio::test]
async fn set_key_accepts_the_prompt_source() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/github", "state": "present"}))
    });
    let running = Running::start(STORE_BEARER, script);

    let out = running
        .run_with_stdin(&["mcp", "set-key", "github"], "prompted-token\n")
        .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let puts = running.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["value"], "prompted-token");
}

#[tokio::test]
async fn set_key_json_reports_the_reference_without_the_value() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/github", "state": "present"}))
    });
    let running = Running::start(STORE_BEARER, script);

    let out = running
        .run_env(
            &[
                "mcp",
                "set-key",
                "github",
                "--from-env",
                "RSIA_P336_TOKEN",
                "--json",
            ],
            &[("RSIA_P336_TOKEN", "json-secret-p336")],
        )
        .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert!(!printed.contains("json-secret-p336"), "{printed}");
    let envelope: Value = serde_json::from_str(&printed).expect("one JSON envelope");
    assert_eq!(envelope["data"]["server"], "github");
    assert_eq!(envelope["data"]["secret_ref"], "store:providers/github");
}

#[tokio::test]
async fn set_key_refuses_before_writing_when_the_server_has_no_reference() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:providers/oauth", "state": "present"}))
    });
    let running = Running::start(
        "[mcp.servers.oauth]\nurl = \"https://oauth.test/mcp\"\n",
        script,
    );

    // The variable is unset: if capture ran before the reference check, this
    // would report the variable instead of the missing `bearer_token`.
    let out = running
        .run_env(
            &["mcp", "set-key", "oauth", "--from-env", "RSIA_P336_UNSET"],
            &[],
        )
        .await;

    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let message = stderr(&out);
    assert!(message.contains("config apply"), "{message}");
    assert!(!message.contains("RSIA_P336_UNSET"), "{message}");
    assert!(running.daemon.requests_named("credential.put").is_empty());
}

#[tokio::test]
async fn clear_key_deletes_the_declared_reference_once() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:providers/github", true)
    });
    let running = Running::start(STORE_BEARER, script);

    let out = running.run(&["mcp", "clear-key", "github"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed true"), "{}", stdout(&out));
    assert_eq!(
        requested_refs(&running.daemon, "credential.delete"),
        vec!["store:providers/github".to_string()]
    );
}

#[tokio::test]
async fn clear_key_without_a_bearer_deletes_both_candidates() {
    let mut script = Script::new();
    script.on("credential.delete", |request, _| {
        let secret_ref = request.params["secret_ref"].as_str().expect("a ref");
        let removed = secret_ref == "store:providers/p336-orphan";
        Reply::Value(json!({"secret_ref": secret_ref, "removed": removed}))
    });
    let running = Running::start(
        "[mcp.servers.p336-orphan]\nurl = \"https://orphan.test/mcp\"\n",
        script,
    );

    let out = running.run(&["mcp", "clear-key", "p336-orphan"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed true"), "{}", stdout(&out));
    let mut refs = requested_refs(&running.daemon, "credential.delete");
    refs.sort();
    assert_eq!(
        refs,
        vec![
            "keychain:p336-orphan".to_string(),
            "store:providers/p336-orphan".to_string(),
        ]
    );
}

#[tokio::test]
async fn clear_key_is_idempotent_when_a_declared_bearer_is_already_absent() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:providers/github", false)
    });
    let running = Running::start(STORE_BEARER, script);

    let out = running.run(&["mcp", "clear-key", "github"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed false"), "{}", stdout(&out));
    assert_eq!(running.daemon.requests_named("credential.delete").len(), 1);
}

#[tokio::test]
async fn clear_key_refuses_a_declaration_that_names_the_oauth_bundle() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:mcp/p336-bad", true)
    });
    let running = Running::start(
        "[mcp.servers.p336-bad]\nbearer_token = \"store:mcp/p336-bad\"\n",
        script,
    );

    let out = running.run(&["mcp", "clear-key", "p336-bad"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("mcp.servers.p336-bad.bearer_token"),
        "{}",
        stderr(&out)
    );
    assert!(
        running
            .daemon
            .requests_named("credential.delete")
            .is_empty()
    );
}

#[tokio::test]
async fn clear_key_points_a_configured_server_without_a_bearer_at_logout() {
    let mut script = Script::new();
    script.on("credential.delete", |request, _| {
        let secret_ref = request.params["secret_ref"].as_str().expect("a ref");
        Reply::Value(json!({"secret_ref": secret_ref, "removed": false}))
    });
    let running = Running::start(
        "[mcp.servers.p336-oauth]\nurl = \"https://oauth.test/mcp\"\n",
        script,
    );

    let out = running.run(&["mcp", "clear-key", "p336-oauth"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("mcp logout p336-oauth"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn clear_key_refuses_a_provider_name_without_contacting_the_daemon() {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(
        dir.path().join("config.toml"),
        "[[providers]]\nprovider_id = \"alpha\"\n\n[mcp.servers.alpha]\nbearer_token = \"keychain:alpha\"\n",
    )
    .expect("config.toml");

    let out = run_at(dir.path(), &["mcp", "clear-key", "alpha"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("provider clear-key"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn clear_key_refuses_a_channel_account_name() {
    let dir = tempfile::tempdir().expect("temp root");

    let out = run_at(dir.path(), &["mcp", "clear-key", "channel-test-bot"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("channel clear-key"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn clear_key_json_reports_the_removed_flag() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:providers/p336-json", true)
    });
    let running = Running::start(
        "[mcp.servers.p336-json]\nbearer_token = \"store:providers/p336-json\"\n",
        script,
    );

    let out = running
        .run(&["mcp", "clear-key", "p336-json", "--json"])
        .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_str(&stdout(&out)).expect("one JSON envelope");
    assert_eq!(envelope["data"]["server"], "p336-json");
    assert_eq!(envelope["data"]["removed"], true);
}

#[tokio::test]
async fn logout_sends_only_a_delete_for_the_oauth_bundle() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:mcp/github", true)
    });
    let running = Running::start(
        "[mcp.servers.github]\nurl = \"https://github.test/mcp\"\n",
        script,
    );

    let out = running.run(&["mcp", "logout", "github"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert!(printed.contains("removed true"), "{printed}");
    assert!(printed.contains("not revoked"), "{printed}");

    // Delete only: the daemon never receives a read, so the session cannot be
    // revoked remotely.
    let methods: Vec<String> = running
        .daemon
        .requests()
        .into_iter()
        .map(|request| request.method)
        .filter(|method| method.starts_with("credential."))
        .collect();
    assert_eq!(methods, vec!["credential.delete".to_string()]);
    assert_eq!(
        requested_refs(&running.daemon, "credential.delete"),
        vec!["store:mcp/github".to_string()]
    );
}

#[tokio::test]
async fn logout_is_idempotent_and_reports_no_remote_revoke() {
    let mut script = Script::new();
    script.on("credential.delete", |request, _| {
        let secret_ref = request.params["secret_ref"].as_str().expect("a ref");
        Reply::Value(json!({"secret_ref": secret_ref, "removed": false}))
    });
    let running = Running::start(
        "[mcp.servers.p336-logout]\nurl = \"https://logout.test/mcp\"\n",
        script,
    );

    let out = running
        .run(&["mcp", "logout", "p336-logout", "--json"])
        .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_str(&stdout(&out)).expect("one JSON envelope");
    assert_eq!(envelope["data"]["server"], "p336-logout");
    assert_eq!(envelope["data"]["removed"], false);
    assert_eq!(envelope["data"]["remote_revoked"], false);
}

#[tokio::test]
async fn logout_refuses_a_static_bearer_server_and_deletes_nothing() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:mcp/static", true)
    });
    let running = Running::start(
        "[mcp.servers.static]\nurl = \"https://static.test/mcp\"\nbearer_token = \"keychain:static\"\n",
        script,
    );

    let out = running.run(&["mcp", "logout", "static"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("clear-key"), "{}", stderr(&out));
    assert!(
        running
            .daemon
            .requests_named("credential.delete")
            .is_empty()
    );
}

#[tokio::test]
async fn logout_rejects_an_unknown_server() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        removed_reply("store:mcp/ghthub", true)
    });
    let running = Running::start("", script);

    let out = running.run(&["mcp", "logout", "ghthub"]).await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        running
            .daemon
            .requests_named("credential.delete")
            .is_empty()
    );
}

#[tokio::test]
async fn an_unreachable_daemon_fails_closed_with_the_start_hint() {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(
        dir.path().join("config.toml"),
        "[mcp.servers.github]\nurl = \"https://github.test/mcp\"\nbearer_token = \"store:providers/github\"\n\n[mcp.servers.oauth]\nurl = \"https://oauth.test/mcp\"\n",
    )
    .expect("config.toml");

    for args in [
        &["mcp", "set-key", "github", "--value", "tok"][..],
        &["mcp", "clear-key", "github"][..],
        &["mcp", "logout", "oauth"][..],
    ] {
        let out = run_at(dir.path(), args).await;
        assert_eq!(
            out.status.code(),
            Some(3),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("rsia daemon start"),
            "{args:?} stderr: {}",
            stderr(&out)
        );
    }
}
