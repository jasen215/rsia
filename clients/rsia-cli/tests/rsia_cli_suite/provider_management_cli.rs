#![allow(dead_code, unused_imports)]
//! `rsia provider list` (spec 143 §4.1) and `rsia provider default` (spec 143
//! §4.2).
//!
//! `list` reads the authored `config.toml` only: no daemon, no keychain.
//! `default` validates locally, edits only `[model]`, and publishes exactly one
//! `config.apply` candidate.

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::Output;

use rsia_cli::cli;
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// Write `root/config.toml`.
fn write_config(root: &Path, text: &str) {
    std::fs::write(root.join("config.toml"), text).unwrap();
}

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

/// Run `provider list` against the temp root holding the config.
async fn list_in(root: &Path, flags: &[&str]) -> Output {
    let root = root.to_str().unwrap().to_string();
    let mut argv = vec!["provider".to_string(), "list".to_string()];
    argv.extend(flags.iter().map(|flag| flag.to_string()));
    argv.push("--root".to_string());
    argv.push(root);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    run_binary(&argv).await
}

const TWO_PROVIDERS: &str = r#"
# authored by hand
[model]
default_provider = "alpha"
default_model = "alpha-1"

[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:alpha"

[[providers.models]]
model = "alpha-1"

[[providers.models]]
model = "alpha-2"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"
"#;

#[test]
fn parses_provider_list_and_rejects_arguments() {
    assert_eq!(
        cli::parse_args(["provider".into(), "list".into()]),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::List {
                template: 0,
                words: Vec::new(),
            },
            connection: cli::GlobalArgs::default(),
        })
    );
    assert_eq!(
        cli::parse_args(["provider".into(), "list".into(), "extra".into()])
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn parses_provider_list_template_flag() {
    assert_eq!(
        cli::parse_args(["provider".into(), "list".into(), "--template".into()]),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::List {
                template: 1,
                words: Vec::new(),
            },
            connection: cli::GlobalArgs::default(),
        })
    );
    assert_eq!(
        cli::parse_args([
            "provider".into(),
            "list".into(),
            "--template".into(),
            "--template".into(),
        ])
        .unwrap_err()
        .exit_code(),
        2
    );
}

#[tokio::test]
async fn lists_every_provider_in_file_order() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), TWO_PROVIDERS);

    let out = list_in(dir.path(), &[]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "stdout: {text}");
    assert_eq!(
        lines[0],
        "alpha - https://alpha.test/v1 alpha-1,alpha-2 keychain"
    );
    assert_eq!(lines[1], "beta - https://beta.test/v1 beta-1 none");
    assert!(text.find("alpha").unwrap() < text.find("beta").unwrap());
}

#[tokio::test]
async fn a_known_template_adds_its_display_name() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "[model]\ndefault_provider = \"openai\"\ndefault_model = \"gpt-5\"\n\n\
         [[providers]]\nprovider_id = \"openai\"\nbase_url = \"https://api.openai.com/v1\"\n\
         secret_ref = \"keychain:openai\"\n\n[[providers.models]]\nmodel = \"gpt-5\"\n",
    );
    let out = list_in(dir.path(), &[]).await;
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text.lines().next(),
        Some("openai OpenAI https://api.openai.com/v1 gpt-5 keychain"),
        "stdout: {text}"
    );
}

#[tokio::test]
async fn template_list_needs_no_config() {
    let dir = tempfile::tempdir().unwrap();
    let out = list_in(dir.path(), &["--template"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 29, "stdout: {text}");
    assert_eq!(
        lines[0],
        "openai OpenAI https://api.openai.com/v1 rsia provider add openai --model <model> --from-env OPENAI_API_KEY"
    );
    assert!(
        text.contains(
            "ollama Ollama http://localhost:11434/v1 rsia provider add ollama --model <model>"
        ),
        "stdout: {text}"
    );
}

#[tokio::test]
async fn template_list_json_reports_candidates_and_example() {
    let dir = tempfile::tempdir().unwrap();
    let out = list_in(dir.path(), &["--template", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    let templates = json["data"]["templates"].as_array().expect("templates");
    assert_eq!(templates.len(), 29);
    assert_eq!(templates[0]["provider_id"], "openai");
    assert_eq!(templates[0]["display"], "OpenAI");
    assert_eq!(
        templates[0]["default_base_url"],
        "https://api.openai.com/v1"
    );
    assert_eq!(
        templates[0]["api_key_env_candidates"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert_eq!(
        templates[0]["example_command"],
        "rsia provider add openai --model <model> --from-env OPENAI_API_KEY"
    );
    let ollama = templates
        .iter()
        .find(|row| row["provider_id"] == "ollama")
        .expect("ollama");
    assert_eq!(ollama["api_key_env_candidates"], serde_json::json!([]));
}

#[tokio::test]
async fn json_list_reports_the_credential_kind_and_never_the_reference() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), TWO_PROVIDERS);

    let out = list_in(dir.path(), &["--json"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("keychain:"), "stdout: {text}");
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    let providers = json["data"]["providers"].as_array().expect("providers");
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0]["provider_id"], "alpha");
    assert_eq!(providers[0]["display"], "-");
    assert_eq!(providers[0]["base_url"], "https://alpha.test/v1");
    assert_eq!(
        providers[0]["models"],
        serde_json::json!(["alpha-1", "alpha-2"])
    );
    assert_eq!(providers[0]["secret"], "keychain");
    assert_eq!(providers[1]["secret"], "none");
}

#[tokio::test]
async fn a_missing_config_is_exit_two_with_the_init_hint() {
    let dir = tempfile::tempdir().unwrap();
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("run `rsia init`"), "stderr: {stderr}");
}

#[tokio::test]
async fn an_unparsable_config_is_exit_five() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), "[[providers]]\napi_key = \"SECRET-VALUE\n");
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(out.status.code(), Some(5));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("config.toml"), "stderr: {stderr}");
    assert!(
        !stderr.contains("SECRET-VALUE"),
        "a parse diagnostic must not echo the source line: {stderr}"
    );
    assert!(stderr.contains("rsia config validate"), "stderr: {stderr}");
}

#[tokio::test]
async fn an_unknown_secret_scheme_is_exit_five_and_names_the_field() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "vault:x"

[[providers.models]]
model = "alpha-1"
"#,
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(out.status.code(), Some(5));
    assert!(out.stdout.is_empty(), "stdout must stay empty");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("providers.0.secret_ref"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn a_config_that_apply_would_reject_still_lists() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"

[[providers.models]]
model = "alpha-1"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"
"#,
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "stdout: {text}");
    assert_eq!(lines[1], "beta - https://beta.test/v1 - none");
}

#[tokio::test]
async fn quiet_prints_nothing() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), TWO_PROVIDERS);
    let out = list_in(dir.path(), &["--quiet"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn keychain_reference_reports_the_keychain_kind() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:alpha"

[[providers.models]]
model = "alpha-1"
"#,
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text.trim(),
        "alpha - https://alpha.test/v1 alpha-1 keychain"
    );
}

#[tokio::test]
async fn store_reference_reports_the_store_kind() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "store:providers/alpha"

[[providers.models]]
model = "alpha-1"
"#,
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.trim(), "alpha - https://alpha.test/v1 alpha-1 store");
}

#[tokio::test]
async fn a_keychain_id_that_names_another_provider_is_exit_five() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:beta"

[[providers.models]]
model = "alpha-1"
"#,
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(out.status.code(), Some(5));
    assert!(out.stdout.is_empty(), "stdout must stay empty");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("providers.0.secret_ref"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn json_failures_use_the_error_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let out = list_in(dir.path(), &["--json"]).await;
    assert_eq!(out.status.code(), Some(2));
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["ok"], false);
    // A local failure has no catalog code: the envelope synthesizes
    // `class: internal` with an empty `code`, and the message carries the
    // `rsia init` hint.
    assert_eq!(json["error"]["class"], "internal", "error: {json}");
    assert_eq!(json["error"]["code"], "", "error: {json}");
    let message = json["error"]["message"].as_str().expect("message");
    assert!(message.contains("run `rsia init`"), "message: {message}");
}

#[tokio::test]
async fn ndjson_is_rejected_with_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), TWO_PROVIDERS);
    let out = list_in(dir.path(), &["--ndjson"]).await;
    assert_eq!(out.status.code(), Some(2));
}

// ---------------------------------------------------------------------------
// `rsia provider default` (spec 143 §4.2)
// ---------------------------------------------------------------------------

/// `TWO_PROVIDERS` after `provider default beta --model beta-1` rewrites the
/// two `[model]` keys. Every other byte stays identical.
const TWO_PROVIDERS_BETA_DEFAULT: &str = r#"
# authored by hand
[model]
default_provider = "beta"
default_model = "beta-1"

[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:alpha"

[[providers.models]]
model = "alpha-1"

[[providers.models]]
model = "alpha-2"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"
"#;

/// A deployment document with no `[model]` table at all.
const TWO_PROVIDERS_NO_MODEL: &str = r#"
[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"

[[providers.models]]
model = "alpha-1"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"
"#;

/// `TWO_PROVIDERS` plus one alias `fast` that targets `alpha-2`.
const ALIAS_CONFIG: &str = r#"
# authored by hand
[model]
default_provider = "alpha"
default_model = "alpha-1"

[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:alpha"

[[providers.models]]
model = "alpha-1"

[[providers.models]]
model = "alpha-2"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"

[model_aliases.fast]
provider_id = "alpha"
model = "alpha-2"
"#;

/// `ALIAS_CONFIG` after `provider default alpha --model fast` rewrites only
/// the `default_model` key to the alias target.
const ALIAS_CONFIG_FAST_DEFAULT: &str = r#"
# authored by hand
[model]
default_provider = "alpha"
default_model = "alpha-2"

[[providers]]
provider_id = "alpha"
base_url = "https://alpha.test/v1"
secret_ref = "keychain:alpha"

[[providers.models]]
model = "alpha-1"

[[providers.models]]
model = "alpha-2"

[[providers]]
provider_id = "beta"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"

[model_aliases.fast]
provider_id = "alpha"
model = "alpha-2"
"#;

/// A fake daemon plus the temp directory that keeps its socket alive.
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

/// A successful `config.apply` reply.
fn applied() -> Reply {
    Reply::Value(json!({
        "generation": "8",
        "status": "applied",
        "cold_paths": [],
        "overridden_paths": [],
    }))
}

/// Start a fake daemon with `config` written under its root. `apply` answers
/// every `config.apply`.
fn start<F>(config: &str, apply: F) -> Running
where
    F: Fn() -> Reply + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), config).expect("config.toml");

    let mut script = Script::new();
    script.on("config.apply", move |_, _| apply());
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// Run `rsia provider default ...` against `running`, appending `--root`.
async fn default_in(running: &Running, args: &[&str]) -> Output {
    let root = running.root().to_str().expect("root").to_string();
    let mut argv: Vec<String> = vec!["provider".to_string(), "default".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    argv.push("--root".to_string());
    argv.push(root);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    run_binary(&argv).await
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
fn parses_provider_default_and_rejects_a_repeated_model() {
    assert_eq!(
        cli::parse_args([
            "provider".into(),
            "default".into(),
            "alpha".into(),
            "--model".into(),
            "alpha-1".into()
        ]),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Default {
                provider_id: "alpha".into(),
                model: vec!["alpha-1".into()],
            },
            connection: cli::GlobalArgs::default(),
        })
    );
    assert_eq!(
        cli::parse_args([
            "provider".into(),
            "default".into(),
            "alpha".into(),
            "--model".into(),
            "a".into(),
            "--model".into(),
            "b".into()
        ])
        .unwrap_err()
        .exit_code(),
        2
    );
}

#[tokio::test]
async fn an_unknown_provider_is_exit_one_and_applies_nothing() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["gamma", "--model", "gamma-1"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_eq!(
        std::fs::read_to_string(running.config_path()).expect("config.toml"),
        TWO_PROVIDERS
    );
}

#[tokio::test]
async fn an_unknown_provider_in_json_mode_uses_the_error_envelope() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["gamma", "--model", "gamma-1", "--json"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["ok"], false, "json: {json}");
    assert_eq!(json["error"]["code"], "not_found", "json: {json}");
    assert_eq!(json["error"]["class"], "not_found", "json: {json}");
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_invalid_provider_id_is_exit_two() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["Alpha", "--model", "alpha-1"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_model_outside_the_provider_is_exit_two() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["alpha", "--model", "beta-1"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_empty_model_is_exit_two() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["alpha", "--model", ""]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn default_publishes_one_apply_with_the_two_key_edit() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["beta", "--model", "beta-1"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert_eq!(applied_content(&running), TWO_PROVIDERS_BETA_DEFAULT);
    assert_eq!(
        std::fs::read_to_string(running.config_path()).expect("config.toml"),
        TWO_PROVIDERS,
        "the local file is never written"
    );

    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec![
            "provider beta",
            "model beta-1",
            "generation 8",
            "status applied",
            "cold_paths -",
            "next: rsia provider test --provider beta",
        ],
        "stdout: {text}"
    );
}

#[tokio::test]
async fn default_prints_a_restart_hint_only_when_cold_paths_are_not_empty() {
    let running = start(TWO_PROVIDERS, || {
        Reply::Value(json!({
            "generation": "9",
            "status": "applied",
            "cold_paths": ["sandbox.backend"],
            "overridden_paths": [],
        }))
    });
    let out = default_in(&running, &["beta", "--model", "beta-1"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec![
            "provider beta",
            "model beta-1",
            "generation 9",
            "status applied",
            "cold_paths sandbox.backend",
            "note restart the daemon for cold paths: sandbox.backend",
            "next: rsia provider test --provider beta",
        ],
        "stdout: {text}"
    );

    let quiet_running = start(TWO_PROVIDERS, applied);
    let empty = default_in(&quiet_running, &["beta", "--model", "beta-1"]).await;
    assert_eq!(empty.status.code(), Some(0), "stderr: {}", stderr(&empty));
    assert!(
        !stdout(&empty).contains("note restart the daemon"),
        "stdout: {}",
        stdout(&empty)
    );
}

#[tokio::test]
async fn default_publishes_a_created_model_table() {
    let running = start(TWO_PROVIDERS_NO_MODEL, applied);
    let out = default_in(&running, &["alpha", "--model", "alpha-1"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let content = applied_content(&running);
    assert_eq!(content.matches("[model]").count(), 1, "{content}");
    assert!(
        content.ends_with("[model]\ndefault_provider = \"alpha\"\ndefault_model = \"alpha-1\"\n"),
        "{content}"
    );
    assert_eq!(content.matches("default_provider").count(), 1, "{content}");
    assert!(content.starts_with(TWO_PROVIDERS_NO_MODEL), "{content}");
}

#[tokio::test]
async fn a_rejected_publication_is_exit_five_and_leaves_the_file_byte_identical() {
    let running = start(TWO_PROVIDERS, || Reply::Error {
        code: ErrorCode::ConfigInvalid,
        message: "providers.0.models must not be empty".into(),
    });
    let out = default_in(&running, &["beta", "--model", "beta-1"]).await;
    assert_eq!(out.status.code(), Some(5), "stderr: {}", stderr(&out));
    assert_eq!(running.daemon.requests_named("config.apply").len(), 1);
    assert_eq!(
        std::fs::read_to_string(running.config_path()).expect("config.toml"),
        TWO_PROVIDERS
    );
}

#[tokio::test]
async fn default_json_envelope_names_the_provider_model_and_generation() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["beta", "--model", "beta-1", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["provider_id"], "beta");
    assert_eq!(json["data"]["model"], "beta-1");
    assert_eq!(json["data"]["generation"], "8");
    assert_eq!(json["data"]["status"], "applied");
    assert_eq!(json["data"]["cold_paths"], json!([]));
}

#[tokio::test]
async fn default_never_echoes_the_secret_reference() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["beta", "--model", "beta-1"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!combined.contains("keychain:"), "output: {combined}");
}

#[tokio::test]
async fn default_quiet_prints_nothing() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["beta", "--model", "beta-1", "--quiet"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(out.stdout.is_empty(), "stdout: {}", stdout(&out));
}

#[tokio::test]
async fn default_ndjson_is_rejected_with_exit_two() {
    let running = start(TWO_PROVIDERS, applied);
    let out = default_in(&running, &["beta", "--model", "beta-1", "--ndjson"]).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn an_alias_writes_and_reports_the_concrete_pair() {
    let running = start(ALIAS_CONFIG, applied);
    let out = default_in(&running, &["alpha", "--model", "fast"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(applied_content(&running), ALIAS_CONFIG_FAST_DEFAULT);
    let lines: Vec<String> = stdout(&out).lines().map(str::to_owned).collect();
    assert_eq!(lines[0], "provider alpha");
    assert_eq!(lines[1], "model alpha-2");
}

#[tokio::test]
async fn an_alias_json_envelope_names_the_concrete_pair() {
    let running = start(ALIAS_CONFIG, applied);
    let out = default_in(&running, &["alpha", "--model", "fast", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["provider_id"], "alpha");
    assert_eq!(json["data"]["model"], "alpha-2");
    assert_eq!(json["data"]["generation"], "8");
}

#[tokio::test]
async fn an_alias_for_another_provider_is_exit_two_and_names_three_values() {
    let running = start(ALIAS_CONFIG, applied);
    let out = default_in(&running, &["beta", "--model", "fast"]).await;
    assert_eq!(out.status.code(), Some(2));
    let text = stderr(&out);
    assert!(text.contains("fast"), "{text}");
    assert!(text.contains("alpha"), "{text}");
    assert!(text.contains("beta"), "{text}");
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_eq!(
        std::fs::read_to_string(running.config_path()).expect("config.toml"),
        ALIAS_CONFIG
    );
}

#[tokio::test]
async fn an_alias_target_outside_the_provider_is_exit_two() {
    // Replace only the alias definition, leaving every provider model intact.
    let unlisted = ALIAS_CONFIG.replace(
        "[model_aliases.fast]\nprovider_id = \"alpha\"\nmodel = \"alpha-2\"",
        "[model_aliases.fast]\nprovider_id = \"alpha\"\nmodel = \"alpha-3\"",
    );
    let running = start(&unlisted, applied);
    let out = default_in(&running, &["alpha", "--model", "fast"]).await;
    assert_eq!(out.status.code(), Some(2));
    let text = stderr(&out);
    assert!(text.contains("fast"), "{text}");
    assert!(text.contains("alpha-3"), "{text}");
    assert!(running.daemon.requests_named("config.apply").is_empty());
}

#[tokio::test]
async fn a_legacy_env_reference_is_rejected_with_a_capture_hint() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "[model]\ndefault_provider = \"alpha\"\n\n\
         [[providers]]\nprovider_id = \"alpha\"\nbase_url = \"https://alpha.test/v1\"\n\
         secret_ref = \"env:ALPHA_KEY\"\n",
    );
    let out = list_in(dir.path(), &[]).await;
    assert_eq!(out.status.code(), Some(5));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("provider add"), "{text}");
    assert!(text.contains("--from-env"), "{text}");
}

// ---------------------------------------------------------------------------
// `rsia provider set-key` / `clear-key` (spec 33.6)
// ---------------------------------------------------------------------------

/// Start `config` with a daemon serving `script`.
fn start_credential_daemon(config: &str, script: Script) -> Running {
    let dir = tempfile::tempdir().expect("temp root");
    write_config(dir.path(), config);
    let daemon = script.start(dir.path());
    Running { daemon, _dir: dir }
}

/// Run `provider <args>` against `running`, appending `--root`.
async fn verb_in(running: &Running, args: &[&str]) -> Output {
    let root = running.root().to_str().expect("root").to_string();
    let mut argv: Vec<String> = vec!["provider".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    argv.push("--root".into());
    argv.push(root);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    run_binary(&argv).await
}

fn status_with(state: &str) -> Reply {
    Reply::Value(json!({
        "entries": [{
            "secret_ref": "keychain:alpha",
            "consumer": "provider:alpha",
            "state": state,
        }],
    }))
}

#[tokio::test]
async fn set_key_sends_one_credential_put_and_never_prints_the_value() {
    let mut script = Script::new();
    script.on("credential.status", |_, _| status_with("present"));
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:alpha", "state": "present"}))
    });
    let running = start_credential_daemon(TWO_PROVIDERS, script);

    let out = verb_in(
        &running,
        &["set-key", "alpha", "--api-key", "sk-new", "--json"],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json envelope");
    assert_eq!(envelope["data"]["replaced_existing"], Value::Bool(true));
    let sent = running.daemon.requests_named("credential.put");
    assert_eq!(sent.len(), 1, "exactly one write");
    assert_eq!(
        sent[0].params,
        json!({
            "protocol_version": "1.0",
            "secret_ref": "keychain:alpha",
            "value": "sk-new",
        })
    );
    assert!(!stdout(&out).contains("sk-new"), "{}", stdout(&out));
    assert!(!stderr(&out).contains("sk-new"), "{}", stderr(&out));
}

#[tokio::test]
async fn set_key_reports_no_replacement_for_an_absent_credential() {
    let mut script = Script::new();
    script.on("credential.status", |_, _| status_with("absent"));
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:alpha", "state": "present"}))
    });
    let running = start_credential_daemon(TWO_PROVIDERS, script);

    let out = verb_in(
        &running,
        &["set-key", "alpha", "--api-key", "sk-new", "--json"],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json envelope");
    assert_eq!(envelope["data"]["replaced_existing"], Value::Bool(false));
}

#[tokio::test]
async fn clear_key_sends_credential_delete_and_removed_false_is_success() {
    let mut script = Script::new();
    script.on("credential.delete", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:alpha", "removed": false}))
    });
    let running = start_credential_daemon(TWO_PROVIDERS, script);

    let out = verb_in(&running, &["clear-key", "alpha"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed 0"), "{}", stdout(&out));
    let sent = running.daemon.requests_named("credential.delete");
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].params,
        json!({"protocol_version": "1.0", "secret_ref": "keychain:alpha"})
    );
}

#[tokio::test]
async fn an_old_daemon_fails_set_key_with_the_restart_hint() {
    let mut script = Script::new();
    script.on("credential.status", |_, _| status_with("present"));
    script.on("credential.put", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    let running = start_credential_daemon(TWO_PROVIDERS, script);

    let out = verb_in(&running, &["set-key", "alpha", "--api-key", "sk-new"]).await;

    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("restart"), "{text}");
    assert!(!text.contains("sk-new"), "{text}");
}

#[tokio::test]
async fn remove_reports_partial_credential_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), TWO_PROVIDERS);
    let mut script = Script::new();
    script.on("config.apply", |_, _| applied());
    script.on("credential.delete", |request, _| {
        if request.params["secret_ref"] == "store:providers/alpha" {
            Reply::Value(json!({"secret_ref": "store:providers/alpha", "removed": true}))
        } else {
            Reply::Error {
                code: ErrorCode::InternalError,
                message: "backend exploded".into(),
            }
        }
    });
    let daemon = script.start(dir.path());
    let root = dir.path().to_str().unwrap().to_string();

    let out = run_binary(&["provider", "remove", "alpha", "--root", &root]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("credentials removed 1"),
        "{}",
        stdout(&out)
    );
    let text = stderr(&out);
    assert!(text.contains("warning:"), "{text}");
    assert!(text.contains("keychain:alpha"), "{text}");
    assert!(text.contains("backend exploded"), "{text}");
    // Both sources were attempted even though the second failed.
    assert_eq!(daemon.requests_named("credential.delete").len(), 2);
}
