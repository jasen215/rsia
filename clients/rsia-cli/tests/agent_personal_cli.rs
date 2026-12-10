//! `rsia agent create --personal` against a fake daemon (spec 143.2).
//!
//! Each test writes the authored `config.toml` under the fake daemon's root,
//! runs the real binary with `--root`, and asserts the files on disk, the
//! candidate published through `config.apply`, and the calls made on the way.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;

use rsia_cli::workspace::{
    Catalog, Profile, ResolutionError, ResolutionInput, WorkspaceMode, resolve,
};
use rsia_protocol::workspace_list::{
    WORKSPACE_LIST_VERSION, WorkspaceEntry, WorkspaceListFile, WorkspaceRootRecord,
};
use rsia_protocol::{AgentId, ErrorCode, RootMode, Timestamp, WorkspaceId};
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const STANDARD_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";

/// The authored deployment document every test starts from.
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

[agents.agent-a]
name = \"Scout\"
workspace_mode = \"follow\"

[channels.feishu]
enabled = false
";

/// What the fake daemon does differently from the happy path.
#[derive(Clone, Copy, Default)]
struct Behavior {
    /// Registered workspaces whose names must not be reused.
    workspace_names: &'static [&'static str],
    /// The error `workspace.add` answers with instead of a view.
    register: Option<ErrorCode>,
    /// The error `config.apply` answers with instead of a generation.
    apply: Option<ErrorCode>,
}

/// A fake daemon plus the temp root that keeps its socket alive.
struct Fixture {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl Fixture {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.root().join("config.toml")).expect("config.toml")
    }
}

/// Start a fake daemon that registers workspaces, answers `agent.list` from the
/// config on disk, and writes `config.apply` content back to that same file.
fn fixture(behavior: Behavior) -> Fixture {
    let dir = tempfile::tempdir().expect("temp root");
    let root = dir.path().to_path_buf();
    std::fs::write(root.join("config.toml"), BASE_CONFIG).expect("config.toml");
    if !behavior.workspace_names.is_empty() {
        let entries = behavior
            .workspace_names
            .iter()
            .map(|name| workspace_entry(name, &root.join("elsewhere")))
            .collect();
        write_workspace_list(&root, entries);
    }

    let shared = Arc::new(root.clone());
    let mut script = Script::new();
    let for_add = Arc::clone(&shared);

    script.on("workspace.add", move |request, _| {
        if let Some(code) = behavior.register {
            return Reply::Error {
                code,
                message: "the registry refused the registration".into(),
            };
        }
        let params = &request.params;
        let id = params["id"].as_str().expect("id").to_string();
        let path = PathBuf::from(params["path"].as_str().expect("path"));
        std::fs::create_dir_all(&path).expect("workspace dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("0700");
        }
        record_workspace(&for_add, &id, &path);
        Reply::Value(json!({
            "handle": id,
            "name": id,
            "roots": [{ "path": path.display().to_string(), "mode": "rw", "primary": true }],
            "generation": 1,
        }))
    });

    let for_agents = Arc::clone(&shared);
    script.on("agent.list", move |_, _| {
        let items = agents_of(&for_agents.join("config.toml"));
        Reply::Value(json!({ "items": items, "next_cursor": null, "has_more": false }))
    });

    let for_apply = Arc::clone(&shared);
    script.on("config.apply", move |request, _| {
        if let Some(code) = behavior.apply {
            return Reply::Error {
                code,
                message: "the daemon could not apply the config".into(),
            };
        }
        let content = request.params["content"].as_str().expect("content");
        std::fs::write(for_apply.join("config.toml"), content).expect("write config");
        Reply::Value(json!({
            "generation": "7",
            "status": "applied",
            "cold_paths": [],
            "overridden_paths": [],
        }))
    });

    let daemon = script.start(&root);
    Fixture { daemon, _dir: dir }
}

/// One valid registry entry whose primary root is `path`.
fn workspace_entry(name: &str, path: &Path) -> WorkspaceEntry {
    // The real registry canonicalizes each root on `workspace.add`, so the
    // stored path must be canonical for resolution to match it. A path that
    // does not exist yet (name-conflict fixtures) keeps its written form.
    let stored = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    WorkspaceEntry {
        trust: rsia_protocol::WorkspaceTrust::Untrusted,
        workspace_id: WorkspaceId::parse(name).expect("workspace id"),
        name: name.to_string(),
        primary_root: stored.display().to_string(),
        roots: vec![WorkspaceRootRecord {
            path: stored.display().to_string(),
            mode: RootMode::Rw,
            primary: true,
        }],
        default_agent_id: None,
        generation: 1,
        created_at: Timestamp::from_millis(0),
    }
}

/// Append one entry to `workspaces/workspace_list.json`, creating the file when
/// it is absent, the way the real registry does on `workspace.add`.
fn record_workspace(root: &Path, name: &str, path: &Path) {
    let file_path = root.join("workspaces/workspace_list.json");
    let mut file = match std::fs::read_to_string(&file_path) {
        Ok(text) => serde_json::from_str::<WorkspaceListFile>(&text).expect("workspace list"),
        Err(_) => WorkspaceListFile {
            version: WORKSPACE_LIST_VERSION,
            revision: 0,
            workspaces: Vec::new(),
            aliases: None,
        },
    };
    file.revision += 1;
    file.workspaces.push(workspace_entry(name, path));
    std::fs::create_dir_all(root.join("workspaces")).expect("workspaces dir");
    std::fs::write(&file_path, serde_json::to_string(&file).expect("json"))
        .expect("workspace_list.json");
}

/// Write a valid `workspaces/workspace_list.json` holding these entries.
fn write_workspace_list(root: &Path, workspaces: Vec<WorkspaceEntry>) {
    let file = WorkspaceListFile {
        version: WORKSPACE_LIST_VERSION,
        revision: 1,
        workspaces,
        aliases: None,
    };
    let path = root.join("workspaces");
    std::fs::create_dir_all(&path).expect("workspaces dir");
    std::fs::write(
        path.join("workspace_list.json"),
        serde_json::to_string(&file).expect("json"),
    )
    .expect("workspace_list.json");
}

/// Rebuild what `agent.list` would report from the config on disk.
fn agents_of(config_path: &Path) -> Vec<Value> {
    let view = rsia_provider::config::read_deployment(config_path)
        .expect("a readable deployment")
        .expect("a deployment");
    view.agents
        .iter()
        .map(|(id, agent)| {
            json!({
                "agent_id": id.as_str(),
                "name": agent.name,
                "default_preset_id": STANDARD_PRESET_ID,
                "preset_generation": 1,
            })
        })
        .collect()
}

/// Run `rsia <args>` against `fixture`, appending `--root`.
async fn run(fixture: &Fixture, args: &[&str]) -> Output {
    let root = fixture.root().to_str().expect("root").to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--root".to_string());
    argv.push(root);
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(BIN)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn envelope(stdout: &[u8]) -> Value {
    serde_json::from_slice(stdout).expect("json envelope")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn a_personal_create_writes_the_drafts_and_a_fixed_agent() {
    let fx = fixture(Behavior::default());
    let out = run(&fx, &["agent", "create", "article", "--personal", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let soul = std::fs::read_to_string(fx.root().join("workspaces/article/SOUL.md"))
        .expect("workspaces/article/SOUL.md");
    assert_eq!(soul, rsia_cli::commands::soul_draft("article", "article"));
    assert!(fx.root().join("workspaces/article").is_dir());
    assert!(fx.root().join("USER.md").is_file());
    assert!(!fx.root().join("workspaces/article/AGENT.md").exists());
    assert!(!fx.root().join("workspaces/article/MEMORY.md").exists());
    assert!(!fx.root().join("personal").exists());
    assert!(!fx.root().join("agents").exists());

    let config = fx.config();
    assert!(config.starts_with("# deployment\n"), "{config}");
    assert!(config.contains("[agents.article]\n"), "{config}");
    assert!(config.contains("workspace_mode = \"fixed\"\n"), "{config}");
    assert!(
        config.contains("default_workspace_id = \"article\"\n"),
        "{config}"
    );
    assert!(config.contains("[channels.feishu.article]\n"), "{config}");
    assert!(config.contains("enabled = false\n"), "{config}");
    assert!(
        config.contains("app_secret_ref = \"keychain:channel-feishu-article\"\n"),
        "{config}"
    );
    assert!(config.contains("[agents.agent-a]\n"), "{config}");

    let added = fx.daemon.requests_named("workspace.add");
    assert_eq!(added.len(), 1, "one registration");
    let params = &added[0].params;
    assert_eq!(params["id"], "article");
    assert_eq!(params["name"], Value::Null);
    assert_eq!(
        params["path"].as_str().expect("path"),
        fx.root().join("workspaces/article").display().to_string()
    );

    let data = &envelope(&out.stdout)["data"];
    assert_eq!(data["personal"], true);
    assert_eq!(data["workspace_id"], "article");
    assert_eq!(data["bot_id"], "article");
    assert_eq!(data["enabled"], false);
    assert_eq!(data["generation"], "7");
    assert_eq!(data["agent_id"], "article");
}

#[tokio::test]
async fn the_text_report_names_the_personal_binding_once() {
    let fx = fixture(Behavior::default());
    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert_eq!(
        text.matches("personal yes (workspace_mode fixed)").count(),
        1,
        "{text}"
    );
    assert!(text.contains("agent article\n"), "{text}");
    assert!(text.contains("workspace article\n"), "{text}");
    assert!(text.contains("bot article disabled\n"), "{text}");
    assert!(
        text.contains("note channels.feishu.enabled is false; enable it too\n"),
        "{text}"
    );
    assert!(
        !text.contains("note SOUL.md already exists"),
        "the draft was written: {text}"
    );
}

#[tokio::test]
async fn an_existing_soul_draft_is_kept_verbatim() {
    let fx = fixture(Behavior::default());
    let dir = fx.root().join("workspaces/article");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("SOUL.md"), b"# Mine\r\nkeep\r\n").expect("soul");

    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        std::fs::read(dir.join("SOUL.md")).expect("read"),
        b"# Mine\r\nkeep\r\n"
    );
    assert!(
        stdout(&out).contains("note SOUL.md already exists; not overwritten"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test]
async fn a_registration_conflict_writes_nothing() {
    let fx = fixture(Behavior {
        register: Some(ErrorCode::Conflict_),
        ..Behavior::default()
    });
    let before = fx.config();

    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    assert_eq!(fx.config(), before);
    assert!(!fx.root().join("USER.md").exists());
    assert!(!fx.root().join("workspaces/article/SOUL.md").exists());
}

#[tokio::test]
async fn a_registration_failure_exits_one_and_writes_nothing() {
    let fx = fixture(Behavior {
        register: Some(ErrorCode::InternalError),
        ..Behavior::default()
    });
    let before = fx.config();

    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(fx.config(), before);
    assert!(!fx.root().join("USER.md").exists());
    assert!(!fx.root().join("workspaces/article/SOUL.md").exists());
    assert!(
        stderr(&out).contains("nothing was written"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn a_taken_workspace_name_is_a_conflict_before_any_call() {
    let fx = fixture(Behavior {
        workspace_names: &["article"],
        ..Behavior::default()
    });
    let before = fx.config();

    let out = run(&fx, &["agent", "create", "article", "--personal", "--json"]).await;
    assert_eq!(out.status.code(), Some(6), "stderr: {}", stderr(&out));
    let failure = envelope(&out.stdout);
    assert_eq!(failure["ok"], false);
    assert_eq!(failure["error"]["details"]["reason"], "name_taken");
    assert!(
        failure["error"]["message"]
            .as_str()
            .expect("message")
            .contains("is already registered"),
        "{failure}"
    );
    assert!(fx.daemon.requests_named("workspace.add").is_empty());
    assert_eq!(fx.config(), before);
    assert!(!fx.root().join("workspaces/article").exists());
}

#[tokio::test]
async fn an_apply_failure_keeps_the_drafts_and_names_config_apply() {
    let fx = fixture(Behavior {
        apply: Some(ErrorCode::ConfigApplyFailed),
        ..Behavior::default()
    });
    let before = fx.config();

    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(5), "stderr: {}", stderr(&out));
    assert!(fx.root().join("workspaces/article/SOUL.md").is_file());
    assert!(fx.root().join("USER.md").is_file());
    assert_eq!(fx.config(), before);

    let text = stderr(&out);
    assert!(text.contains("rsia config status"), "{text}");
    assert!(text.contains("rsia config apply"), "{text}");
    assert!(text.contains("SOUL.md and USER.md are kept"), "{text}");
}

#[tokio::test]
async fn personal_and_bind_workspace_are_mutually_exclusive() {
    for args in [
        [
            "agent",
            "create",
            "article",
            "--personal",
            "--bind-workspace",
            "x",
        ],
        [
            "agent",
            "create",
            "article",
            "--bind-workspace",
            "x",
            "--personal",
        ],
    ] {
        let fx = fixture(Behavior::default());
        let out = run(&fx, &args).await;
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
        assert!(fx.daemon.requests_named("workspace.add").is_empty());
        assert!(!fx.root().join("workspaces/article").exists());
    }
}

#[tokio::test]
async fn the_created_agent_is_fixed_to_its_internal_workspace() {
    let fx = fixture(Behavior::default());
    let other = fx.root().join("other");
    std::fs::create_dir_all(&other).expect("other dir");
    write_workspace_list(&fx.root(), vec![workspace_entry("other", &other)]);

    let out = run(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let agent = AgentId::parse("article").expect("agent id");
    let profile = Profile::load(&fx.root(), Some(agent)).expect("profile");
    assert_eq!(profile.workspace_mode, WorkspaceMode::Fixed);
    assert_eq!(
        profile
            .default_workspace_id
            .as_ref()
            .map(ToString::to_string),
        Some("article".to_string())
    );

    let catalog = Catalog::load(&fx.root()).expect("catalog");
    let error = resolve(
        &ResolutionInput {
            cwd: &other,
            explicit: None,
            env: None,
            profile: &profile,
        },
        &catalog,
    )
    .expect_err("a fixed agent may not run in another workspace");
    assert!(
        matches!(
            error,
            ResolutionError::Forbidden {
                reason: "workspace_fixed",
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(error.exit_code(), 4);

    let inside = fx.root().join("workspaces/article");
    let resolution = resolve(
        &ResolutionInput {
            cwd: &inside,
            explicit: None,
            env: None,
            profile: &profile,
        },
        &catalog,
    )
    .expect("the internal workspace resolves");
    assert_eq!(
        resolution.id().map(|id| id.to_string()),
        Some("article".to_string())
    );
}
