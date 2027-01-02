#![allow(dead_code, unused_imports)]
//! `rsia init`: the setup plan execution and its final report (p41.1, p134).

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use rsia_cli::cli::{GlobalArgs, InitOptions};
use rsia_cli::commands::CliError;
use rsia_cli::commands::setup::execute::Runner;
use rsia_cli::commands::setup::prompt::ScriptedPrompter;
use rsia_cli::commands::setup::report::{Outcome, RunReport, SecretLine};
use rsia_protocol::AgentId;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// The store reference the shared non-interactive flags select.
const STORE_REF: &str = "store:providers/moonshot";

/// The value an interactive run types at the `api key:` prompt.
const TYPED_VALUE: &str = "sk-interactive-value";

/// The non-interactive flags the p41.1 acceptance keeps. Secret-focused tests
/// append either `--secret-ref` (with a seeded store) or `--no-secret`.
const NON_INTERACTIVE: &[&str] = &[
    "--non-interactive",
    "--provider",
    "moonshot",
    "--model",
    "kimi-k2.7-code-highspeed",
    "--base-url",
    "https://api.moonshot.cn/v1",
    "--agent-id",
    "agent-a",
];

const HANDLE: &str = "workspace-a";
const STANDARD_PRESET: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";
const MINIMAL_PRESET: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

/// The fake daemon variations the tests need.
#[derive(Debug, Clone, Default)]
struct Behavior {
    /// `config.apply` reports that a restart is required.
    restart_required: bool,
    /// `credential.put` answers `unsupported`.
    put_unsupported: bool,
    /// Other backend states the daemon reports on a write.
    put_state: Option<&'static str>,
}

struct Output {
    status: u8,
    stdout: String,
    stderr: String,
}

struct Fixture {
    daemon: FakeDaemon,
    root: tempfile::TempDir,
    project: tempfile::TempDir,
    /// The `credential.status` view this daemon serves.
    credentials: Arc<Mutex<CredentialTable>>,
}

/// The daemon's credential view: one state word per declared reference.
#[derive(Default)]
struct CredentialTable {
    entries: Vec<(String, &'static str)>,
}

impl Fixture {
    fn root(&self) -> &Path {
        self.root.path()
    }

    fn project(&self) -> &Path {
        self.project.path()
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.root().join("config.toml")).expect("config.toml")
    }

    /// Declare `secret_ref` in the daemon's `credential.status` view.
    fn declare(&self, secret_ref: &str, state: &'static str) {
        let mut table = self.credentials.lock().expect("credential table");
        table.entries.retain(|(known, _)| known != secret_ref);
        table.entries.push((secret_ref.to_owned(), state));
    }
}

/// Declare one provider credential present in the daemon view and return its
/// `store:` ref.
fn seed_secret(fx: &Fixture, provider: &str) -> String {
    let entry = format!("store:providers/{provider}");
    fx.declare(&entry, "present");
    entry
}

/// The Workspace list entry the daemon's `workspace.add` writes back.
fn write_catalog(root: &Path, project: &Path, _default_agent: Option<&str>) {
    let primary = std::fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf());
    let primary = primary.display().to_string();
    let directory = root.join("workspaces");
    std::fs::create_dir_all(&directory).expect("workspace directory");
    std::fs::write(
        directory.join("workspace_list.json"),
        json!({
            "version": 2,
            "revision": 1,
            "workspaces": [{
                "workspace_id": HANDLE,
                "name": "project",
                "path": primary,
                "added_at": 0
            }]
        })
        .to_string(),
    )
    .expect("workspace list");
}

fn agent_view(agent_id: Value) -> Value {
    json!({
        "agent_id": agent_id,
        "name": "Scout",
        "default_preset_id": STANDARD_PRESET,
        "preset_generation": 1,
        "root": "/project",
        "presets": []
    })
}

fn apply_view(restart_required: bool) -> Value {
    if restart_required {
        // A cold path is the real restart signal; `config.apply` has no
        // `restart_required` field.
        json!({
            "generation": "1",
            "status": "applied",
            "cold_paths": ["sandbox.mode"],
            "overridden_paths": []
        })
    } else {
        json!({
            "generation": "1",
            "status": "applied",
            "cold_paths": [],
            "overridden_paths": []
        })
    }
}

/// A temp data root with a scripted daemon and a temp project directory.
fn fixture() -> Fixture {
    fixture_with(Behavior::default())
}

fn fixture_with(behavior: Behavior) -> Fixture {
    let root = tempfile::tempdir().expect("data root");
    let project = tempfile::tempdir().expect("project");
    let root_path = root.path().to_path_buf();
    let project_path = project.path().to_path_buf();
    let credentials = Arc::new(Mutex::new(CredentialTable::default()));

    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 0}))
    });

    let status_credentials = Arc::clone(&credentials);
    script.on("credential.status", move |_, _| {
        let table = status_credentials.lock().expect("credential table");
        let entries: Vec<Value> = table
            .entries
            .iter()
            .map(|(secret_ref, state)| {
                json!({
                    "secret_ref": secret_ref,
                    "consumer": "provider:moonshot",
                    "state": state
                })
            })
            .collect();
        Reply::Value(json!({ "entries": entries }))
    });

    let put_credentials = Arc::clone(&credentials);
    let put_unsupported = behavior.put_unsupported;
    script.on("credential.put", move |request, _| {
        let secret_ref = request.params["secret_ref"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if put_unsupported {
            return Reply::ErrorData {
                code: rsia_protocol::ErrorCode::InternalError,
                message: "the secret backend is unsupported".into(),
                data: json!({ "secret_ref": secret_ref, "state": "unsupported" }),
            };
        }
        if let Some(state) = behavior.put_state {
            return Reply::ErrorData {
                code: rsia_protocol::ErrorCode::Forbidden,
                message: format!("the secret backend is {state}"),
                data: json!({ "secret_ref": secret_ref, "state": state }),
            };
        }
        let mut table = put_credentials.lock().expect("credential table");
        table.entries.retain(|(known, _)| known != &secret_ref);
        table.entries.push((secret_ref.clone(), "present"));
        Reply::Value(json!({ "secret_ref": secret_ref, "state": "present" }))
    });

    let apply_root = root_path.clone();
    script.on("config.apply", move |request, _| {
        let content = request.params["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        std::fs::create_dir_all(&apply_root).expect("root");
        std::fs::write(apply_root.join("config.toml"), &content).expect("config");
        Reply::Value(apply_view(behavior.restart_required))
    });

    let add_root = root_path.clone();
    script.on("workspace.add", move |request, _| {
        let path = request.params["path"]
            .as_str()
            .map(PathBuf::from)
            .unwrap_or_default();
        write_catalog(&add_root, &path, None);
        Reply::Value(json!({
            "handle": HANDLE,
            "name": "project",
            "path": path.display().to_string(),
        }))
    });

    let list_root = root_path.clone();
    script.on("workspace.list", move |_, _| {
        let file = std::fs::read_to_string(list_root.join("workspaces/workspace_list.json")).unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(&file).unwrap_or_else(|_| json!({"revision":1,"workspaces":[]}));
        let items = parsed.get("workspaces").and_then(|v| v.as_array()).map(|rows| rows.iter().map(|e| json!({"handle":e["workspace_id"],"name":e["name"],"path":e["path"]})).collect::<Vec<_>>()).unwrap_or_default();
        Reply::Value(json!({"revision":parsed.get("revision").cloned().unwrap_or(json!(1)),"page":{"items":items,"next_cursor":null,"has_more":false}}))
    });

    let restart = behavior.restart_required;
    script.on("config.status", move |_, _| {
        Reply::Value(json!({
            "saved": "1",
            "applied": "1",
            "generation": "1",
            "restart_required": restart
        }))
    });

    script.on("agent.get", move |request, _| {
        Reply::Value(agent_view(request.params["agent_id"].clone()))
    });

    script.on("workspace.get", move |_, _| {
        let project = project_path.display().to_string();
        Reply::Value(json!({
            "handle": HANDLE,
            "name": "project",
            "roots": [{"path": project, "mode": "rw", "primary": true}],
            "generation": 1
        }))
    });

    script.on("workspace.update", |_, _| {
        Reply::Value(json!({
            "handle": HANDLE,
            "name": "project",
            "roots": [{"path": "/project", "mode": "rw", "primary": true}],
            "archived": false,
            "generation": 2
        }))
    });

    script.on("config.models", |_, _| {
        Reply::Value(json!({
            "current": {
                "provider_id": "moonshot",
                "model": "kimi-k2.7-code-highspeed",
                "context_window": 131072,
                "max_output_tokens": 8192
            },
            "source": "deployment_default",
            "choices": []
        }))
    });
    script.on("preset.resolve", |_, _| {
        Reply::Value(json!({
            "preset": {"preset_id": STANDARD_PRESET, "generation": 1},
            "prompt_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            "source": "agent_default",
            "narrowing": {
                "remove_tools": [],
                "remove_skills": [],
                "remove_capabilities": []
            }
        }))
    });
    let daemon = script.start(root.path());
    Fixture {
        daemon,
        root,
        project,
        credentials,
    }
}

/// Run init against `root`, always appending `--workspace-root <project> --root <root>`.
async fn run_init(root: &Path, project: &Path, extra: &[&str]) -> Output {
    let mut args: Vec<String> = vec!["init".into()];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args.push("--workspace-root".into());
    args.push(project.display().to_string());
    args.push("--root".into());
    args.push(root.display().to_string());
    run_cli(args, None).await
}

/// Run the binary with exactly `args`; optionally point `RSIA_HOME` at `home`.
async fn run_cli(args: Vec<String>, home: Option<PathBuf>) -> Output {
    let output = tokio::task::spawn_blocking(move || {
        let mut command = Command::new(BIN);
        command.args(&args).stdin(Stdio::null());
        if let Some(home) = home {
            command.env("RSIA_HOME", home);
        }
        command.output().expect("run rsia")
    })
    .await
    .expect("join spawn_blocking");
    Output {
        status: output.status.code().map_or(1, |code| code as u8),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The options an interactive run receives: every value but the secret comes
/// from a flag, so only the Secret step prompts.
fn interactive_options(project: &Path, secret_ref: Option<&str>) -> InitOptions {
    InitOptions {
        provider: vec!["moonshot".into()],
        model: vec!["kimi-k2.7-code-highspeed".into()],
        base_url: vec!["https://api.moonshot.cn/v1".into()],
        secret_ref: secret_ref.map(str::to_owned).into_iter().collect(),
        workspace: vec![project.to_path_buf()],
        agent_name: vec!["Scout".into()],
        agent_id: vec![AgentId::parse("agent-a").expect("agent id")],
        ..InitOptions::default()
    }
}

/// Run [`Runner`] against `fx`'s daemon with a scripted prompter.
///
/// The binary only reaches the interactive Secret step through a terminal, so
/// this drives the same [`Runner`] the binary builds.
async fn run_runner(
    fx: &Fixture,
    options: &InitOptions,
    prompter: &mut ScriptedPrompter,
) -> Result<RunReport, CliError> {
    let connection = GlobalArgs {
        socket: Some(fx.daemon.socket()),
        ..GlobalArgs::default()
    };
    let client = rsia_cli::commands::connect_one_shot(&connection)
        .await
        .expect("connect to the fake daemon");
    let local = rsia_cli::commands::setup::state::read_local(fx.root()).expect("local state");
    let selection =
        rsia_cli::commands::setup::plan::Selection::from_flags(options, &local).expect("selection");
    let mut runner = Runner {
        client: &client,
        root: fx.root(),
        prompter,
        interactive: true,
        force: false,
        selection,
        local,
    };
    let report = runner.run().await;
    let _ = client.close().await;
    report
}

/// Run `future` with file descriptors 1 and 2 redirected into `path`.
///
/// [`Runner`] reports progress with `println!`/`eprintln!`, which bypass
/// Rust's in-process capture, so a leak guard has to read the descriptors
/// themselves. Nextest runs each test in its own process, and the descriptors
/// are restored before the value is returned.
async fn capture_stdio<F: std::future::Future>(path: &Path, future: F) -> F::Output {
    use std::io::Write as _;

    let file = std::fs::File::create(path).expect("capture file");
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let saved_out = rustix::io::dup(rustix::stdio::stdout()).expect("save stdout");
    let saved_err = rustix::io::dup(rustix::stdio::stderr()).expect("save stderr");
    rustix::stdio::dup2_stdout(&file).expect("redirect stdout");
    rustix::stdio::dup2_stderr(&file).expect("redirect stderr");

    let output = future.await;

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    rustix::stdio::dup2_stdout(&saved_out).expect("restore stdout");
    rustix::stdio::dup2_stderr(&saved_err).expect("restore stderr");
    output
}

/// Write an existing `config.toml` with one `[agents.<id>]` table bound to
/// `workspace`, plus the provider/model/secret values `NON_INTERACTIVE`
/// selects.
fn write_existing_config_with_agent_bound_to(root: &Path, id: &str, name: &str, workspace: &str) {
    let table = format!(
        "[agents.{id}]\n\
         name = \"{name}\"\n\
         workspace_mode = \"follow\"\n\
         default_workspace_id = \"{workspace}\"\n\
         default_preset_id = \"{STANDARD_PRESET}\"\n"
    );
    write_config_with_tables(root, &table);
}

/// Write an existing `config.toml` with one `[agents.<id>]` table in the
/// current shape (no binding), plus the provider/model/secret values
/// `NON_INTERACTIVE` selects.
fn write_existing_config_with_agent(root: &Path, id: &str, name: &str) {
    let table = format!(
        "[agents.{id}]\n\
         name = \"{name}\"\n\
         workspace_mode = \"follow\"\n\
         default_preset_id = \"{STANDARD_PRESET}\"\n"
    );
    write_config_with_tables(root, &table);
}

/// Write the provider/model/secret values `NON_INTERACTIVE` selects followed by
/// the given Agent tables.
fn write_config_with_tables(root: &Path, tables: &str) {
    let text = format!(
        "[model]\n\
         default_provider = \"moonshot\"\n\
         default_model = \"kimi-k2.7-code-highspeed\"\n\
         \n\
         [[providers]]\n\
         provider_id = \"moonshot\"\n\
         kind = \"openai_compatible\"\n\
         base_url = \"https://api.moonshot.cn/v1\"\n\
         secret_ref = \"store:providers/moonshot\"\n\
         \n\
         [[providers.models]]\n\
         model = \"kimi-k2.7-code-highspeed\"\n\
         context_window = 131072\n\
         max_output_tokens = 8192\n\
         \n\
         {tables}"
    );
    std::fs::write(root.join("config.toml"), text).expect("config.toml");
}

/// The current `config.toml` bytes, or `None` when it does not exist.
fn config_bytes(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(root.join("config.toml")).ok()
}

fn apply_count(fx: &Fixture) -> usize {
    fx.daemon
        .requests()
        .iter()
        .filter(|request| request.method == "config.apply")
        .count()
}

/// The flags without the `--agent-id` pair the shared constants carry.
fn without_agent_id<'a>(flags: &'a [&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::new();
    let mut skip = false;
    for flag in flags {
        if skip {
            skip = false;
            continue;
        }
        if *flag == "--agent-id" {
            skip = true;
            continue;
        }
        kept.push(*flag);
    }
    kept
}

/// `flags` plus `--no-secret`, for a run that is not about secrets.
fn no_secret<'a>(flags: &'a [&'a str]) -> Vec<&'a str> {
    let mut kept = flags.to_vec();
    kept.push("--no-secret");
    kept
}

#[tokio::test]
async fn workspace_root_registers_that_directory() {
    let fx = fixture();
    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);

    let adds = fx.daemon.requests_named("workspace.add");
    assert_eq!(adds.len(), 1);
    let expected = std::fs::canonicalize(fx.project()).expect("canonical project");
    assert_eq!(
        Path::new(adds[0].params["path"].as_str().expect("path")),
        expected
    );
    let trust = fx.daemon.requests_named("workspace.trust_set");
    assert_eq!(trust.len(), 1);
    assert_eq!(trust[0].params["trust"], "trusted");
    assert!(
        !fx.config().contains("default_workspace_id"),
        "{}",
        fx.config()
    );
}

#[tokio::test]
async fn non_interactive_init_requires_workspace_root() {
    let fx = fixture();
    let mut args: Vec<String> = std::iter::once("init".to_string())
        .chain(NON_INTERACTIVE.iter().map(|flag| (*flag).to_string()))
        .collect();
    args.push("--root".into());
    args.push(fx.root().display().to_string());

    let output = run_cli(args, None).await;
    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("missing --workspace-root <path>"),
        "{}",
        output.stderr
    );
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn init_writes_the_agent_table_and_no_agent_directory() {
    let fx = fixture();
    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);

    let config = fx.config();
    assert!(
        config.contains("[agent]\ndefault_agent = \"agent-a\""),
        "{config}"
    );
    assert!(config.contains("[agents.agent-a]"), "{config}");
    assert!(!config.contains("default_workspace_id"), "{config}");
    assert!(config.contains("workspace_mode = \"follow\""), "{config}");
    assert!(
        config.contains(&format!("default_preset_id = \"{STANDARD_PRESET}\"")),
        "{config}"
    );
    assert!(!fx.root().join("agents").exists());
    assert_eq!(apply_count(&fx), 1);
}

#[tokio::test]
async fn init_writes_an_agent_table_and_applies_the_config() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let output = run_init(
        fx.root(),
        fx.project(),
        &[
            "--non-interactive",
            "--provider",
            "moonshot",
            "--model",
            "kimi-k2.7-code-highspeed",
            "--base-url",
            "https://api.moonshot.cn/v1",
            "--secret-ref",
            &reference,
            "--agent-name",
            "Scout",
        ],
    )
    .await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("result ready"),
        "stdout={} stderr={}",
        output.stdout,
        output.stderr
    );
    assert!(output.stdout.contains("secret present"));
    let methods: Vec<_> = fx
        .daemon
        .requests()
        .into_iter()
        .map(|request| request.method)
        .filter(|method| !method.ends_with(".capabilities"))
        .collect();
    for expected in [
        "daemon.health",
        "workspace.add",
        "config.apply",
        "agent.get",
    ] {
        assert!(
            methods.contains(&expected.to_string()),
            "missing {expected}"
        );
    }
    assert!(!methods.contains(&"provider.test".to_string()));
    let apply = fx.daemon.requests_named("config.apply")[0].params.clone();
    let content = apply["content"].as_str().expect("content");
    assert!(content.contains("provider_id = \"moonshot\""));
    assert!(content.contains("secret_ref = \"store:providers/moonshot\""));
    assert!(
        content.contains("[agent]\ndefault_agent = \"scout\""),
        "{content}"
    );
    assert!(content.contains("[agents.scout]"), "{content}");
    assert!(!content.contains("context_window ="), "{content}");
    assert!(!content.contains("max_output_tokens ="), "{content}");
}

#[tokio::test]
async fn a_fresh_root_ends_ready_and_writes_the_identity_files() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("result ready"),
        "stdout={} stderr={}",
        output.stdout,
        output.stderr
    );
    assert!(output.stdout.contains("next none"));
    let config = fx.config();
    assert!(config.contains("[agents.agent-a]"), "{config}");
    assert!(
        config.contains(&format!("default_preset_id = \"{STANDARD_PRESET}\"")),
        "{config}"
    );
    assert!(config.contains("[cron]"), "{config}");
    assert!(config.contains("[sandbox.fs]"), "{config}");
    assert!(config.contains("read_scope = \"scoped\""), "{config}");
    assert!(!config.contains("full_disk"), "{config}");
    let document: toml_edit::DocumentMut = config.parse().expect("config.toml parses");
    let zone = document["cron"]["time_zone"]
        .as_str()
        .expect("[cron].time_zone is a string");
    assert!(!zone.is_empty(), "the default zone is non-empty");
    assert!(jiff::tz::TimeZone::get(zone).is_ok(), "{zone}");
    assert_eq!(
        document["sandbox"]["fs"]["read_scope"].as_str(),
        Some("scoped")
    );
    assert_eq!(
        std::fs::read_to_string(fx.root().join("USER.md")).unwrap(),
        "# User\n"
    );
    assert!(!fx.root().join("SOUL.md").exists());
    assert!(!fx.root().join("MEMORY.md").exists());
    assert!(!fx.root().join("agents").exists());
}

#[tokio::test]
async fn a_second_identical_run_writes_nothing() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);

    let first = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(first.status, 0, "stderr: {}", first.stderr);
    assert!(first.stdout.contains("result ready"), "{}", first.stdout);
    let config = std::fs::read(fx.root().join("config.toml")).expect("config");
    let adds = fx.daemon.requests_named("workspace.add").len();
    let applies = fx.daemon.requests_named("config.apply").len();

    let second = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(second.status, 0, "stderr: {}", second.stderr);
    assert!(second.stdout.contains("result ready"), "{}", second.stdout);
    assert_eq!(
        std::fs::read(fx.root().join("config.toml")).unwrap(),
        config
    );
    assert_eq!(fx.daemon.requests_named("workspace.add").len(), adds);
    assert_eq!(fx.daemon.requests_named("config.apply").len(), applies);
}

#[tokio::test]
async fn a_rerun_after_a_partial_run_keeps_the_config_and_finishes() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    let first = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(first.status, 0, "stderr: {}", first.stderr);
    let config = std::fs::read(fx.root().join("config.toml")).expect("config");
    let applies = fx.daemon.requests_named("config.apply").len();

    std::fs::remove_file(fx.root().join("USER.md")).expect("remove USER.md");

    let second = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(second.status, 0, "stderr: {}", second.stderr);
    assert!(second.stdout.contains("result ready"), "{}", second.stdout);
    assert_eq!(
        std::fs::read(fx.root().join("config.toml")).unwrap(),
        config
    );
    assert_eq!(fx.daemon.requests_named("config.apply").len(), applies);
    assert_eq!(
        std::fs::read_to_string(fx.root().join("USER.md")).unwrap(),
        "# User\n"
    );
}

#[tokio::test]
async fn an_existing_user_md_is_untouched() {
    let fx = fixture();
    std::fs::write(fx.root().join("USER.md"), "custom\n").unwrap();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert_eq!(
        std::fs::read_to_string(fx.root().join("USER.md")).unwrap(),
        "custom\n"
    );
}

#[tokio::test]
async fn bindings_mismatch_is_reported_and_kept_in_non_interactive() {
    let fx = fixture();
    write_catalog(fx.root(), fx.project(), None);
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("bindings consistent"),
        "{}",
        output.stdout
    );
    assert!(fx.daemon.requests_named("workspace.update").is_empty());
}

#[tokio::test]
async fn force_replaces_an_edited_config_without_claiming_format_preservation() {
    let fx = fixture();
    let edited = "# keep me\n\
[model]\ndefault_provider = \"moonshot\"\n\
default_model = \"kimi-k2.7-code-highspeed\"\n\
\n\
[[providers]]\nprovider_id = \"moonshot\"\nkind = \"openai_compatible\"\n\
base_url = \"https://api.moonshot.cn/v1\"\nsecret_ref = \"keychain:moonshot\"\n\
\n\
[[providers.models]]\nmodel = \"kimi-k2.7-code-highspeed\"\n\
context_window = 131072\nmax_output_tokens = 8192\n";
    std::fs::write(fx.root().join("config.toml"), edited).expect("existing config");
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);

    let refused = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(refused.status, 6, "stderr: {}", refused.stderr);
    assert_eq!(
        std::fs::read_to_string(fx.root().join("config.toml")).unwrap(),
        edited
    );
    assert!(fx.daemon.requests().is_empty());

    flags.push("--force");
    let forced = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(forced.status, 0, "stderr: {}", forced.stderr);
    assert!(!forced.stdout.contains("format"));
    let written = fx.daemon.requests_named("config.apply")[0].params["content"]
        .as_str()
        .expect("content")
        .to_string();
    assert_eq!(
        std::fs::read_to_string(fx.root().join("config.toml")).unwrap(),
        written
    );
    assert!(!written.contains("keep me"));
    assert!(written.contains("[agents.agent-a]"));
}

#[tokio::test]
async fn a_restart_required_apply_reports_partial() {
    let fx = fixture_with(Behavior {
        restart_required: true,
        ..Behavior::default()
    });
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("result partial"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .contains("next restart the daemon and rerun rsia init"),
        "{}",
        output.stdout
    );
}

#[tokio::test]
async fn the_preset_flag_is_written_into_the_agent_table() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    flags.extend(["--preset", "minimal"]);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let config = fx.config();
    assert!(
        config.contains(&format!("default_preset_id = \"{MINIMAL_PRESET}\"")),
        "{config}"
    );
}

#[tokio::test]
async fn init_defaults_to_the_encrypted_store() {
    let fx = fixture();
    let options = interactive_options(fx.project(), None);
    // One answer stores the secret, the next accepts the bindings update.
    let mut prompter = ScriptedPrompter::new(&[], &[true, true], &[TYPED_VALUE]);
    let capture = tempfile::tempdir().expect("capture dir");
    let captured = capture.path().join("stdio.txt");

    let report = capture_stdio(&captured, run_runner(&fx, &options, &mut prompter))
        .await
        .expect("run init");

    // The default reference is written once through the daemon.
    let puts = fx.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1, "exactly one credential.put");
    assert_eq!(puts[0].params["secret_ref"], STORE_REF);
    assert_eq!(puts[0].params["value"], TYPED_VALUE);
    // The reference reaches the config; the value never does.
    assert!(
        fx.config()
            .contains("secret_ref = \"store:providers/moonshot\"")
    );
    assert!(!fx.config().contains(TYPED_VALUE));
    assert_eq!(report.secret, SecretLine::Present);
    assert_eq!(report.result, Outcome::Ready);
    let stdio = std::fs::read_to_string(captured).expect("captured stdio");
    assert!(
        stdio.contains("secret_ref store:providers/moonshot"),
        "{stdio}"
    );
    assert!(!stdio.contains(TYPED_VALUE), "{stdio}");
}

#[tokio::test]
async fn init_secret_ref_can_select_the_keychain() {
    let fx = fixture();
    fx.declare("keychain:moonshot", "present");
    let options = interactive_options(fx.project(), Some("keychain:moonshot"));
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[]);
    let report = run_runner(&fx, &options, &mut prompter)
        .await
        .expect("run init");
    assert!(fx.daemon.requests_named("credential.put").is_empty());
    assert!(fx.config().contains("secret_ref = \"keychain:moonshot\""));
    assert!(!fx.config().contains(TYPED_VALUE));
    assert_eq!(report.secret, SecretLine::Present);
    assert_eq!(report.result, Outcome::Ready);
}

#[tokio::test]
async fn init_secret_ref_can_write_a_missing_keychain() {
    let fx = fixture();
    let options = interactive_options(fx.project(), Some("keychain:moonshot"));
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[TYPED_VALUE]);
    let report = run_runner(&fx, &options, &mut prompter)
        .await
        .expect("run init");
    let puts = fx.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "keychain:moonshot");
    assert_eq!(puts[0].params["value"], TYPED_VALUE);
    assert!(fx.config().contains("secret_ref = \"keychain:moonshot\""));
    assert!(!fx.config().contains(TYPED_VALUE));
    assert_eq!(report.secret, SecretLine::Present);
}

#[tokio::test]
async fn a_store_secret_ref_selects_no_keychain_write() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    assert_eq!(reference, STORE_REF);
    let options = interactive_options(fx.project(), Some(STORE_REF));
    // The only prompt left is the bindings offer; the secret is already set.
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[]);

    let report = run_runner(&fx, &options, &mut prompter)
        .await
        .expect("run init");

    assert!(
        fx.daemon.requests_named("credential.put").is_empty(),
        "an existing store reference is not written again"
    );
    assert!(
        fx.config()
            .contains("secret_ref = \"store:providers/moonshot\"")
    );
    assert_eq!(report.secret, SecretLine::Present);
}

#[tokio::test]
async fn an_unsupported_keychain_write_exits_three_and_names_the_store() {
    let fx = fixture_with(Behavior {
        put_unsupported: true,
        ..Behavior::default()
    });
    let options = interactive_options(fx.project(), Some("keychain:moonshot"));
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[TYPED_VALUE]);

    let error = run_runner(&fx, &options, &mut prompter)
        .await
        .expect_err("an unsupported backend fails the Secret step");

    assert_eq!(error.exit_code(), 3, "{error}");
    let message = error.display_message();
    assert!(
        message.contains("--secret-ref store:providers/moonshot"),
        "{message}"
    );
    assert!(!message.contains(TYPED_VALUE), "{message}");
    assert!(
        fx.daemon.requests_named("config.apply").is_empty(),
        "a failed Secret step must not publish a config"
    );
    assert!(!fx.root().join("config.toml").exists());
    assert!(
        !fx.root().join("secrets").exists(),
        "the CLI must not write a local store"
    );
    assert_eq!(fx.daemon.requests_named("credential.put").len(), 1);
}

#[tokio::test]
async fn a_store_failure_does_not_fall_back_to_the_keychain() {
    let fx = fixture_with(Behavior {
        put_unsupported: true,
        ..Behavior::default()
    });
    let options = interactive_options(fx.project(), None);
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[TYPED_VALUE]);
    let error = run_runner(&fx, &options, &mut prompter)
        .await
        .expect_err("store failure");
    assert_eq!(error.exit_code(), 3, "{error}");
    let message = error.display_message();
    assert!(
        message.contains("--secret-ref keychain:moonshot"),
        "{message}"
    );
    assert!(!message.contains(TYPED_VALUE));
    let puts = fx.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], STORE_REF);
    assert!(fx.daemon.requests_named("config.apply").is_empty());
    assert!(!fx.root().join("config.toml").exists());
    assert!(!fx.root().join("secrets").exists());
}

#[tokio::test]
async fn a_denied_init_backend_does_not_fall_back() {
    a_backend_failure_does_not_fall_back("denied", 4).await;
}

#[tokio::test]
async fn an_unavailable_init_backend_does_not_fall_back() {
    a_backend_failure_does_not_fall_back("unavailable", 3).await;
}

async fn a_backend_failure_does_not_fall_back(state: &'static str, exit: u8) {
    for (source, other) in [
        (STORE_REF, "keychain:moonshot"),
        ("keychain:moonshot", STORE_REF),
    ] {
        let fx = fixture_with(Behavior {
            put_state: Some(state),
            ..Behavior::default()
        });
        let options = interactive_options(fx.project(), Some(source));
        let mut prompter = ScriptedPrompter::new(&[], &[true], &[TYPED_VALUE]);
        let error = run_runner(&fx, &options, &mut prompter)
            .await
            .expect_err("backend failure");
        assert_eq!(error.exit_code(), exit, "{error}");
        let message = error.display_message();
        let expected_state = if state == "unavailable" {
            "secret backend unavailable".to_owned()
        } else {
            format!("the secret backend is {state}")
        };
        assert!(message.contains(&expected_state), "{message}");
        assert!(
            message.contains(&format!("--secret-ref {other}")),
            "{message}"
        );
        assert!(!message.contains(TYPED_VALUE));
        let puts = fx.daemon.requests_named("credential.put");
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].params["secret_ref"], source);
        assert!(fx.daemon.requests_named("config.apply").is_empty());
        assert!(!fx.root().join("config.toml").exists());
        assert!(!fx.root().join("secrets").exists());
    }
}

#[tokio::test]
async fn init_declining_the_store_prompt_writes_nothing() {
    let fx = fixture();
    let options = interactive_options(fx.project(), None);
    let mut prompter = ScriptedPrompter::new(&[], &[false, true], &[]);
    let capture = tempfile::tempdir().expect("capture dir");
    let captured = capture.path().join("stdio.txt");
    let report = capture_stdio(&captured, run_runner(&fx, &options, &mut prompter))
        .await
        .expect("decline secret");
    assert_eq!(report.secret, SecretLine::Unverified);
    assert_eq!(report.result, Outcome::Partial);
    assert!(fx.daemon.requests_named("credential.put").is_empty());
    assert!(fx.daemon.requests_named("config.apply").is_empty());
    assert!(!fx.root().join("secrets").exists());
    let stdio = std::fs::read_to_string(captured).expect("captured stdio");
    assert!(
        stdio.contains("write it later with rsia provider add moonshot"),
        "{stdio}"
    );
    assert!(!stdio.contains("--store"));
    assert!(!stdio.contains(TYPED_VALUE));
}

#[tokio::test]
async fn init_cancelling_the_secret_prompt_writes_nothing() {
    for answers in [&[][..], &[true][..]] {
        let fx = fixture();
        let options = interactive_options(fx.project(), None);
        let mut prompter = ScriptedPrompter::new(&[], answers, &[]);
        let error = run_runner(&fx, &options, &mut prompter)
            .await
            .expect_err("cancelled prompt");
        assert_eq!(error.exit_code(), 130, "{error}");
        assert!(fx.daemon.requests_named("credential.put").is_empty());
        assert!(fx.daemon.requests_named("config.apply").is_empty());
        assert!(!fx.root().join("config.toml").exists());
        assert!(!fx.root().join("secrets").exists());
    }
}

#[tokio::test]
async fn no_output_contains_the_secret_value() {
    let fx = fixture();
    let options = interactive_options(fx.project(), None);
    let mut prompter = ScriptedPrompter::new(&[], &[true, true], &[TYPED_VALUE]);
    let capture = tempfile::tempdir().expect("capture dir");
    let captured = capture.path().join("stdio.txt");

    let report = capture_stdio(&captured, run_runner(&fx, &options, &mut prompter))
        .await
        .expect("run init");

    // The value is only ever a `credential.put` parameter.
    let puts = fx.daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["value"], TYPED_VALUE);
    assert_eq!(report.secret, SecretLine::Present);

    let stdio = std::fs::read_to_string(&captured).expect("captured stdio");
    assert!(
        !stdio.is_empty(),
        "the capture must see the Runner's own output"
    );
    assert!(!stdio.contains(TYPED_VALUE), "{stdio}");
    assert!(
        prompter
            .transcript()
            .iter()
            .any(|line| line.contains("store the API key for moonshot now? [y/N]"))
    );
    assert!(
        fx.config()
            .contains("secret_ref = \"store:providers/moonshot\"")
    );

    let decline_fx = fixture();
    let options = interactive_options(decline_fx.project(), None);
    let mut prompter = ScriptedPrompter::new(&[], &[false, true], &[]);
    let report = capture_stdio(&captured, run_runner(&decline_fx, &options, &mut prompter))
        .await
        .expect("decline secret");
    assert_eq!(report.secret, SecretLine::Unverified);
    let stdio = std::fs::read_to_string(&captured).expect("captured stdio");
    assert!(!stdio.contains(TYPED_VALUE));
    assert!(
        decline_fx
            .daemon
            .requests_named("credential.put")
            .is_empty()
    );
    let denial_fx = fixture_with(Behavior {
        put_state: Some("denied"),
        ..Behavior::default()
    });
    let options = interactive_options(denial_fx.project(), Some("keychain:moonshot"));
    let mut prompter = ScriptedPrompter::new(&[], &[true], &[TYPED_VALUE]);
    let error = capture_stdio(&captured, run_runner(&denial_fx, &options, &mut prompter))
        .await
        .expect_err("denied backend");
    assert_eq!(error.exit_code(), 4);
    let message = error.display_message();
    assert!(
        message.contains("--secret-ref store:providers/moonshot"),
        "{message}"
    );
    assert!(!message.contains(TYPED_VALUE));
    assert!(denial_fx.daemon.requests_named("config.apply").is_empty());
    assert!(!denial_fx.root().join("secrets").exists());
    assert!(!fx.config().contains(TYPED_VALUE), "{}", fx.config());
}

#[tokio::test]
async fn a_second_identical_run_creates_no_second_agent() {
    let fx = fixture();
    let flags = no_secret(NON_INTERACTIVE);
    let first = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(first.status, 0, "stderr: {}", first.stderr);
    assert!(first.stdout.contains("result partial"), "{}", first.stdout);
    assert!(first.stdout.contains("secret skipped"));
    let written = fx.config();
    assert_eq!(written.matches("[agents.").count(), 1, "{written}");

    let second = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(second.status, 0, "stderr: {}", second.stderr);
    assert!(
        second.stdout.contains("result partial"),
        "{}",
        second.stdout
    );
    assert!(second.stdout.contains("secret skipped"));
    assert_eq!(fx.config(), written);
}

#[tokio::test]
async fn a_socket_without_a_root_exits_two() {
    let fx = fixture();
    let args = vec![
        "init".into(),
        "--non-interactive".into(),
        "--provider".into(),
        "moonshot".into(),
        "--model".into(),
        "m".into(),
        "--base-url".into(),
        "https://example.test/v1".into(),
        "--secret-ref".into(),
        "store:providers/moonshot".into(),
        "--workspace-root".into(),
        fx.project().display().to_string(),
        "--socket".into(),
        fx.root()
            .join("run")
            .join("rsia.sock")
            .display()
            .to_string(),
    ];

    let output = run_cli(args, Some(fx.root().to_path_buf())).await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(!fx.root().join("config.toml").exists());
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn socket_and_root_exit_two_before_a_config_conflict() {
    let fx = fixture();
    std::fs::write(fx.root().join("config.toml"), "[model]\n").expect("existing config");
    let args = vec![
        "init".into(),
        "--non-interactive".into(),
        "--provider".into(),
        "moonshot".into(),
        "--model".into(),
        "m".into(),
        "--base-url".into(),
        "https://example.test/v1".into(),
        "--secret-ref".into(),
        "store:providers/moonshot".into(),
        "--workspace-root".into(),
        fx.project().display().to_string(),
        "--socket".into(),
        fx.root()
            .join("run")
            .join("rsia.sock")
            .display()
            .to_string(),
        "--root".into(),
        fx.root().display().to_string(),
    ];

    let output = run_cli(args, None).await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn a_legacy_agent_file_is_ignored() {
    let fx = fixture();
    let directory = fx.root().join("agents").join("legacy");
    std::fs::create_dir_all(&directory).expect("legacy agent directory");
    std::fs::write(directory.join("AGENT.md"), "---\nschema: wrong\n---\n").expect("agent doc");

    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(!output.stderr.contains("AGENT.md"), "{}", output.stderr);
    assert!(fx.config().contains("[agents.agent-a]"));
}

#[tokio::test]
async fn an_existing_agent_table_is_not_rewritten() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    write_existing_config_with_agent(fx.root(), "agent-a", "Rex");
    let before = std::fs::read(fx.root().join("config.toml")).expect("config");

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let after = std::fs::read(fx.root().join("config.toml")).expect("config");
    assert_eq!(before, after, "init must not overwrite an existing Agent");
}

#[tokio::test]
async fn a_legacy_table_bound_to_another_workspace_is_left_alone() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    write_catalog(fx.root(), fx.project(), None);
    write_existing_config_with_agent_bound_to(fx.root(), "agent-a", "Scout", "workspace-b");
    let before = config_bytes(fx.root());

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("result ready"),
        "stdout={} stderr={}",
        output.stdout,
        output.stderr
    );
    assert_eq!(config_bytes(fx.root()), before);
    assert_eq!(apply_count(&fx), 0);
    assert!(fx.daemon.requests_named("workspace.add").is_empty());
}

#[tokio::test]
async fn force_does_not_rewrite_a_legacy_binding() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference, "--force"]);
    write_catalog(fx.root(), fx.project(), None);
    write_existing_config_with_agent_bound_to(fx.root(), "agent-a", "Scout", "workspace-b");
    let before = config_bytes(fx.root());

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert_eq!(config_bytes(fx.root()), before);
    assert_eq!(apply_count(&fx), 0);
}

#[tokio::test]
async fn check_reports_a_legacy_binding_as_satisfied() {
    let fx = fixture();
    fx.declare(STORE_REF, "present");
    write_catalog(fx.root(), fx.project(), None);
    write_existing_config_with_agent_bound_to(fx.root(), "agent-a", "Scout", "workspace-b");

    let output = run_init(fx.root(), fx.project(), &["--check"]).await;

    assert_eq!(
        output.status, 0,
        "stdout: {} stderr: {}",
        output.stdout, output.stderr
    );
    assert!(
        output.stdout.contains("agent satisfied"),
        "{}",
        output.stdout
    );
    assert!(fx.daemon.requests_named("workspace.add").is_empty());
}

#[tokio::test]
async fn an_explicit_agent_id_names_the_table() {
    let fx = fixture();
    let mut flags = without_agent_id(NON_INTERACTIVE);
    flags.extend(["--agent-id", "my-agent", "--agent-name", "My Agent"]);
    flags.push("--no-secret");
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let config = fx.config();
    assert!(config.contains("[agents.my-agent]"), "{config}");
    assert!(config.contains("name = \"My Agent\""), "{config}");
    assert!(!fx.root().join("agents").exists());
}

#[tokio::test]
async fn an_invalid_agent_id_exits_two_without_a_config_write() {
    let fx = fixture();
    let before = config_bytes(fx.root());
    let mut flags = without_agent_id(NON_INTERACTIVE);
    flags.extend(["--agent-id", "My Agent"]);
    flags.push("--no-secret");
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 2);
    assert!(output.stderr.contains("invalid agent id"));
    assert!(output.stderr.contains("\"my-agent\""));
    assert!(!fx.root().join("config.toml").exists());
    assert!(!fx.root().join("agents").exists());
    assert!(fx.daemon.requests().is_empty());
    assert_eq!(config_bytes(fx.root()), before);
}

#[tokio::test]
async fn a_mismatched_agent_table_is_refused_before_workspace_registration() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    write_catalog(fx.root(), fx.project(), None);
    // The table pins `workspace_mode = "fixed"`, while the canonical
    // document writes `follow`; a `default_workspace_id` alone would be
    // tolerated.
    write_config_with_tables(
        fx.root(),
        "[agents.agent-a]\nworkspace_mode = \"fixed\"\n\
         default_workspace_id = \"workspace-b\"\n",
    );
    let before = config_bytes(fx.root());

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 6, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
    assert!(!fx.root().join("USER.md").exists());
    assert_eq!(config_bytes(fx.root()), before);
}

#[tokio::test]
async fn changing_the_agent_id_on_a_rerun_exits_six() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    write_existing_config_with_agent(fx.root(), "agent-a", "Scout");
    let mut flags = without_agent_id(NON_INTERACTIVE);
    flags.extend(["--secret-ref", reference.as_str()]);
    flags.extend(["--agent-id", "agent-b"]);
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 6);
    assert!(output.stderr.contains("agent id cannot change"));
    assert!(fx.config().contains("[agents.agent-a]"));
    assert!(!fx.config().contains("[agents.agent-b]"));
}

#[tokio::test]
async fn a_name_without_a_derivable_id_requires_agent_id() {
    let fx = fixture();
    let mut flags = without_agent_id(NON_INTERACTIVE);
    flags.extend(["--agent-name", "文章"]);
    flags.push("--no-secret");
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 2);
    assert!(output.stderr.contains("pass --agent-id"));
    assert!(!fx.root().join("config.toml").exists());
}

#[tokio::test]
async fn an_explicit_agent_name_rewrites_the_table_with_force() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    write_existing_config_with_agent_bound_to(fx.root(), "agent-a", "Rex", HANDLE);

    flags.extend(["--agent-name", "Scout"]);
    let refused = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(refused.status, 6, "stderr: {}", refused.stderr);
    assert!(fx.config().contains("name = \"Rex\""));

    flags.push("--force");
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(fx.config().contains("name = \"Scout\""));
    assert!(
        !fx.config().contains("default_workspace_id"),
        "a full rewrite uses the new table: {}",
        fx.config()
    );
}

#[tokio::test]
async fn user_md_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let fx = fixture();
    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let user_mode = std::fs::metadata(fx.root().join("USER.md"))
        .expect("USER.md")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(user_mode, 0o600, "USER.md must be private");
    assert!(!fx.root().join("agents").exists());
}

#[tokio::test]
async fn invalid_inputs_exit_two_without_side_effects() {
    for extra in [
        ["--provider", "Moon Shot"].as_slice(),
        ["--provider", "p", "--model", "m\"x"].as_slice(),
        ["--provider", "p", "--model", "m", "--base-url", "ftp://x"].as_slice(),
        [
            "--provider",
            "p",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--secret-ref",
            "plain",
        ]
        .as_slice(),
        [
            "--provider",
            "p",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--agent-name",
            " a ",
        ]
        .as_slice(),
        [
            "--provider",
            "p",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--secret-ref",
            "env:",
        ]
        .as_slice(),
    ] {
        let fx = fixture();
        let mut flags = vec!["--non-interactive"];
        flags.extend(extra);
        if !flags.contains(&"--base-url") {
            flags.extend(["--base-url", "https://x"]);
        }
        if !flags.contains(&"--secret-ref") {
            flags.extend(["--secret-ref", "store:providers/moonshot"]);
        }
        let output = run_init(fx.root(), fx.project(), &flags).await;
        assert_eq!(output.status, 2, "{flags:?} stderr: {}", output.stderr);
        assert!(!fx.root().join("config.toml").exists(), "{flags:?}");
        assert!(!fx.root().join("agents").exists(), "{flags:?}");
        assert!(fx.daemon.requests().is_empty(), "{flags:?}");
    }
}

#[tokio::test]
async fn a_different_config_without_force_exits_six_without_requests() {
    let fx = fixture();
    std::fs::write(
        fx.root().join("config.toml"),
        "[model]\ndefault_model = \"other\"\n",
    )
    .expect("existing config");

    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 6);
    assert!(fx.daemon.requests().is_empty());
    assert_eq!(
        std::fs::read_to_string(fx.root().join("config.toml")).expect("config"),
        "[model]\ndefault_model = \"other\"\n"
    );
}

#[tokio::test]
async fn force_bypasses_the_conflict() {
    let fx = fixture();
    std::fs::write(fx.root().join("config.toml"), "[model]\n").expect("existing config");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--force", "--no-secret"]);

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let apply = fx.daemon.requests_named("config.apply")[0].params.clone();
    assert!(
        apply["content"]
            .as_str()
            .expect("content")
            .contains("default_provider = \"moonshot\"")
    );
}

#[tokio::test]
async fn non_interactive_without_required_flags_exits_two() {
    let fx = fixture();
    let output = run_init(fx.root(), fx.project(), &["--non-interactive"]).await;
    assert_eq!(output.status, 2);
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn non_interactive_without_a_secret_exits_two() {
    let fx = fixture();
    let mut flags = NON_INTERACTIVE.to_vec();
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(output.stderr.contains("--secret-ref"));
    assert!(fx.daemon.requests().is_empty());
    flags.push("--no-secret");
    let no_secret = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(no_secret.status, 0, "stderr: {}", no_secret.stderr);
    assert!(
        no_secret.stdout.contains("secret skipped"),
        "{}",
        no_secret.stdout
    );
}

#[tokio::test]
async fn a_local_template_fills_the_base_url_and_omits_the_secret() {
    let fx = fixture();
    let flags = [
        "--non-interactive",
        "--provider",
        "ollama",
        "--model",
        "llama3",
        "--agent-id",
        "agent-a",
    ];
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    let config = fx.config();
    assert!(
        config.contains("base_url = \"http://localhost:11434/v1\""),
        "{config}"
    );
    assert!(!config.contains("secret_ref"), "{config}");
}

#[tokio::test]
async fn a_remote_template_still_requires_a_secret() {
    let fx = fixture();
    let flags = [
        "--non-interactive",
        "--provider",
        "openai",
        "--model",
        "gpt-5",
        "--agent-id",
        "agent-a",
    ];
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(output.stderr.contains("--secret-ref"), "{}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn a_non_tty_without_non_interactive_exits_two() {
    let fx = fixture();
    let output = run_init(fx.root(), fx.project(), &[]).await;
    assert_eq!(output.status, 2);
    assert!(output.stderr.contains("--non-interactive"));
    assert!(fx.daemon.requests().is_empty());
}

#[tokio::test]
async fn a_missing_daemon_exits_three_and_writes_nothing() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("data");
    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(&root, Path::new("/tmp"), &flags).await;
    assert_eq!(output.status, 3);
    assert!(!root.join("config.toml").exists());
    assert!(!root.join("agents").exists());
}

#[tokio::test]
async fn check_prints_every_step_and_writes_nothing() {
    let fx = fixture();
    let before = std::fs::read_dir(fx.root()).unwrap().count();
    let output = run_init(fx.root(), fx.project(), &["--check"]).await;
    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(output.stdout.contains("provider missing required=true"));
    assert!(output.stdout.contains("secret missing"));
    assert_eq!(std::fs::read_dir(fx.root()).unwrap().count(), before);
    assert!(!fx.root().join("config.toml").exists());
    assert!(!fx.root().join("agents").exists());
}

#[tokio::test]
async fn check_never_calls_provider_test() {
    let fx = fixture();
    let _ = run_init(fx.root(), fx.project(), &["--check"]).await;
    assert!(fx.daemon.requests_named("provider.test").is_empty());
}

#[tokio::test]
async fn check_reads_the_secret_state_from_the_daemon() {
    let fx = fixture();
    fx.declare(STORE_REF, "present");
    let output = run_init(
        fx.root(),
        fx.project(),
        &[
            "--check",
            "--provider",
            "moonshot",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--secret-ref",
            STORE_REF,
        ],
    )
    .await;

    assert!(
        output.stdout.contains("secret satisfied"),
        "{}",
        output.stdout
    );
    assert_eq!(
        fx.daemon.requests_named("credential.status").len(),
        1,
        "the probe is one credential.status request"
    );
}

#[tokio::test]
async fn check_marks_an_unreachable_daemon_secret_unverified() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("data");
    let output = run_init(
        &root,
        Path::new("/tmp"),
        &[
            "--check",
            "--provider",
            "moonshot",
            "--secret-ref",
            STORE_REF,
        ],
    )
    .await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("secret unverified"),
        "{}",
        output.stdout
    );
    assert!(
        !output.stdout.contains("secret missing"),
        "{}",
        output.stdout
    );
}

/// p148 AC-14: `--model` is a literal id even when an alias of that name
/// exists, so `--check` reports the alias token as unlisted rather than
/// resolving it.
#[tokio::test]
async fn check_treats_a_model_alias_as_a_literal_id() {
    let fx = fixture();
    let authored = "[model]\ndefault_provider = \"moonshot\"\n\
                    default_model = \"fast\"\n\
                    \n[[providers]]\nprovider_id = \"moonshot\"\n\
                    kind = \"openai_compatible\"\n\
                    base_url = \"https://api.moonshot.cn/v1\"\n\
                    secret_ref = \"store:providers/moonshot\"\n\
                    \n[[providers.models]]\nmodel = \"kimi-k2.7-code-highspeed\"\n\
                    context_window = 131072\nmax_output_tokens = 8192\n\
                    \n[model_aliases.fast]\nprovider_id = \"moonshot\"\n\
                    model = \"kimi-k2.7-code-highspeed\"\n";
    std::fs::write(fx.root().join("config.toml"), authored).expect("existing config");

    let output = run_init(
        fx.root(),
        fx.project(),
        &[
            "--check",
            "--provider",
            "moonshot",
            "--model",
            "fast",
            "--base-url",
            "https://x",
            "--secret-ref",
            "store:providers/moonshot",
        ],
    )
    .await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("model missing required=true"),
        "the alias token must not be resolved: {}",
        output.stdout
    );
    assert_eq!(
        std::fs::read_to_string(fx.root().join("config.toml")).expect("config"),
        authored
    );
}

#[tokio::test]
async fn check_marks_a_store_secret_missing() {
    let fx = fixture();
    fx.declare(STORE_REF, "absent");
    let output = run_init(
        fx.root(),
        fx.project(),
        &[
            "--check",
            "--provider",
            "moonshot",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--secret-ref",
            "store:providers/moonshot",
        ],
    )
    .await;
    assert_eq!(output.status, 2);
    assert!(output.stdout.contains("secret missing"));
    assert_eq!(fx.daemon.requests_named("credential.status").len(), 1);
}

/// The status view lists only refs the published config declares. A store
/// entry that exists without a declaration is therefore invisible, and the
/// plan reports the step `Missing` rather than pretending it is present.
#[tokio::test]
async fn check_reports_an_undeclared_reference_missing() {
    let fx = fixture();
    let output = run_init(
        fx.root(),
        fx.project(),
        &[
            "--check",
            "--provider",
            "moonshot",
            "--model",
            "m",
            "--base-url",
            "https://x",
            "--secret-ref",
            STORE_REF,
        ],
    )
    .await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("secret missing"),
        "{}",
        output.stdout
    );
    assert_eq!(
        fx.daemon.requests_named("credential.status").len(),
        1,
        "the probe still asked the daemon"
    );
    assert!(
        fx.daemon.requests_named("credential.put").is_empty(),
        "--check never writes"
    );
    assert!(!fx.root().join("config.toml").exists());
}

#[tokio::test]
async fn check_does_not_create_a_missing_root() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("data");
    let output = run_cli(
        vec![
            "init".into(),
            "--check".into(),
            "--root".into(),
            root.display().to_string(),
        ],
        None,
    )
    .await;
    assert_eq!(output.status, 2);
    assert!(!root.exists());
}

/// Parse stdout as exactly one JSON value.
fn json_stdout(output: &Output) -> Value {
    serde_json::from_str(output.stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "stdout is not one JSON value: {error}\nstdout: {}\nstderr: {}",
            output.stdout, output.stderr
        )
    })
}

#[tokio::test]
async fn no_secret_reports_partial_with_a_next_command() {
    let fx = fixture();
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.push("--no-secret");
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("secret skipped"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("result partial"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("next rsia init"),
        "{}",
        output.stdout
    );
}

#[tokio::test]
async fn an_invalid_preset_exits_two_before_writing() {
    let fx = fixture();
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--no-secret", "--preset", "nope"]);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
    assert!(!fx.root().join("config.toml").exists());
}

#[tokio::test]
async fn an_existing_agent_with_a_different_preset_exits_six() {
    let fx = fixture();
    let reference = seed_secret(&fx, "moonshot");
    write_existing_config_with_agent(fx.root(), "agent-a", "Scout");
    // The flags supply the same store reference as the existing config, so
    // only the preset differs.
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", &reference]);
    flags.extend(["--preset", "minimal"]);

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 6, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
    assert!(
        fx.config()
            .contains(&format!("default_preset_id = \"{STANDARD_PRESET}\""))
    );
}

#[tokio::test]
async fn a_corrupt_config_exits_six_without_requests() {
    let fx = fixture();
    let corrupt = b"[model\n";
    std::fs::write(fx.root().join("config.toml"), corrupt).expect("corrupt config");

    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 6, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
    assert_eq!(
        std::fs::read(fx.root().join("config.toml")).expect("config"),
        corrupt
    );
}

#[tokio::test]
async fn a_vanished_workspace_exits_two_before_any_write() {
    let fx = fixture();
    write_catalog(fx.root(), fx.project(), None);
    let before = config_bytes(fx.root());
    std::fs::remove_dir_all(fx.project()).expect("remove the registered workspace");

    let flags = no_secret(NON_INTERACTIVE);
    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    assert!(fx.daemon.requests().is_empty());
    assert!(!fx.root().join("agents").exists());
    assert_eq!(config_bytes(fx.root()), before);
}

#[tokio::test]
async fn a_missing_daemon_wins_over_multiple_agents() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("data");
    std::fs::create_dir_all(&root).expect("root");
    write_config_with_tables(
        &root,
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
         [agents.agent-b]\nworkspace_mode = \"follow\"\n",
    );

    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--secret-ref", STORE_REF]);
    let output = run_init(&root, Path::new("/tmp"), &flags).await;

    assert_eq!(output.status, 3, "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains(&format!(
            "rsia daemon run --foreground --root {}",
            root.display()
        )),
        "{}",
        output.stdout
    );
}

#[tokio::test]
async fn non_tty_init_does_not_touch_the_service_manager() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("data");
    std::fs::create_dir_all(&root).expect("root");
    let project = scratch.path().join("project");
    std::fs::create_dir_all(&project).expect("project");
    let bin = scratch.path().join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let manager_log = scratch.path().join("manager.log");
    let name = if cfg!(target_os = "macos") {
        "launchctl"
    } else {
        "systemctl"
    };
    let manager = bin.join(name);
    std::fs::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nexit 0\n",
            manager_log.display()
        ),
    )
    .expect("manager");
    std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o700)).expect("mode");

    let args: Vec<String> = NON_INTERACTIVE
        .iter()
        .map(|value| (*value).to_string())
        .chain(std::iter::once("--no-secret".to_string()))
        .collect();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let home = scratch.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        let mut command = Command::new(BIN);
        command
            .arg("init")
            .args(&args)
            .arg("--workspace-root")
            .arg(&project)
            .arg("--root")
            .arg(&root)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("PATH", path)
            .stdin(Stdio::null());
        command.output().expect("run rsia")
    })
    .await
    .expect("join spawn_blocking");

    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("rsia daemon run --foreground"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !manager_log.exists(),
        "the service manager must not be called"
    );
}

#[tokio::test]
async fn json_failures_use_the_failure_envelope() {
    let fx = fixture();
    std::fs::write(fx.root().join("config.toml"), "[model\n").expect("corrupt config");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--json", "--no-secret"]);

    let output = run_init(fx.root(), fx.project(), &flags).await;

    assert_eq!(output.status, 6, "stderr: {}", output.stderr);
    let value = json_stdout(&output);
    assert_eq!(value["ok"], json!(false), "{}", output.stdout);
    assert!(value["error"].is_object(), "{}", output.stdout);
}

#[tokio::test]
async fn json_check_reports_the_plan() {
    let fx = fixture();
    let output = run_init(fx.root(), fx.project(), &["--check", "--json"]).await;

    assert_eq!(output.status, 2, "stderr: {}", output.stderr);
    let value = json_stdout(&output);
    assert_eq!(value["ok"], json!(true), "{}", output.stdout);
    assert_eq!(
        value["data"]["result"],
        json!("partial"),
        "{}",
        output.stdout
    );
    assert!(
        value["data"]["steps"].is_array(),
        "the plan must list every step: {}",
        output.stdout
    );
}

#[tokio::test]
async fn json_daemon_down_uses_the_failure_envelope() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("data");
    let mut flags = NON_INTERACTIVE.to_vec();
    flags.extend(["--json", "--no-secret"]);

    let output = run_init(&root, Path::new("/tmp"), &flags).await;

    assert_eq!(output.status, 3, "stderr: {}", output.stderr);
    let value = json_stdout(&output);
    assert_eq!(value["ok"], json!(false), "{}", output.stdout);
    assert!(
        output.stderr.contains(&format!(
            "rsia daemon run --foreground --root {}",
            root.display()
        )),
        "the command must go to stderr under --json: {}",
        output.stderr
    );
}

#[tokio::test]
async fn init_accepts_a_store_reference() {
    let fx = fixture();
    let flags = [
        "--non-interactive",
        "--provider",
        "moonshot",
        "--model",
        "kimi-k2",
        "--base-url",
        "https://api.moonshot.cn/v1",
        "--agent-id",
        "agent-a",
        "--secret-ref",
        "store:providers/moonshot",
    ];
    seed_secret(&fx, "moonshot");
    let output = run_init(fx.root(), fx.project(), &flags).await;
    assert_eq!(output.status, 0, "stderr: {}", output.stderr);
    assert!(
        fx.config()
            .contains("secret_ref = \"store:providers/moonshot\"")
    );
    assert!(!fx.config().contains("env:"));
    assert!(!output.stdout.contains("sk-"));
}
