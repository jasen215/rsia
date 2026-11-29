//! Strict publication loading (spec 29 rules 1, 7; 28.2 §3.6).
//!
//! A publication reads only `config.toml` and its `[agents.<id>]` tables. Old
//! `agents/<id>/AGENT.md` files are never read.

use std::collections::BTreeMap;
use std::path::Path;

use rsia_core::config::{DEPLOYMENT_SCHEMA, deployment_layer_from_toml, load_publication};
use rsia_protocol::{AgentId, ErrorCode};

fn id() -> AgentId {
    AgentId::parse("scout").unwrap()
}

fn deployment_toml(root: &Path, text: &str) {
    std::fs::write(root.join("config.toml"), text).unwrap();
}

#[test]
fn agents_are_read_from_config_toml_not_from_files() {
    let root = tempfile::tempdir().unwrap();
    deployment_toml(root.path(), "[agents.scout]\n");
    let legacy = root.path().join("agents").join("legacy");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(
        legacy.join("AGENT.md"),
        "---\nname: Legacy\nworkspace_mode: follow\n---\nBody.\n",
    )
    .unwrap();

    let snapshot = load_publication(root.path(), &BTreeMap::new(), None).unwrap();

    assert_eq!(snapshot.agents().len(), 1);
    assert_eq!(snapshot.agents()[&id()].name, "scout");
}

#[test]
fn removing_an_agent_table_removes_it_from_the_snapshot() {
    let root = tempfile::tempdir().unwrap();
    deployment_toml(
        root.path(),
        "[agents.scout]\nname = \"Scout\"\n\n[agents.rival]\nname = \"Rival\"\n",
    );
    let before = load_publication(root.path(), &BTreeMap::new(), None).unwrap();
    assert_eq!(before.agents().len(), 2);

    deployment_toml(root.path(), "[agents.scout]\nname = \"Scout\"\n");
    let after = load_publication(root.path(), &BTreeMap::new(), None).unwrap();
    assert_eq!(after.agents().len(), 1);
    assert!(after.agents().contains_key(&id()));
}

#[test]
fn the_digest_changes_when_a_configured_agent_changes() {
    let root = tempfile::tempdir().unwrap();
    let text = "[agents.scout]\nname = \"Scout\"\n";
    deployment_toml(root.path(), text);
    let first = load_publication(root.path(), &BTreeMap::new(), None).unwrap();
    let second = load_publication(root.path(), &BTreeMap::new(), None).unwrap();
    assert_eq!(first.digest().unwrap(), second.digest().unwrap());

    deployment_toml(root.path(), "[agents.scout]\nname = \"Renamed\"\n");
    let third = load_publication(root.path(), &BTreeMap::new(), None).unwrap();
    assert_ne!(first.digest().unwrap(), third.digest().unwrap());
}

#[test]
fn comments_blank_lines_and_key_order_do_not_change_the_digest() {
    let first = tempfile::tempdir().unwrap();
    deployment_toml(
        first.path(),
        "# a deployment comment\n\n[model]\ndefault_model = \"m\"\ndefault_provider = \"p\"\n\n\
         [[providers]]\nprovider_id = \"p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://p.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"m\"\ncontext_window = 1\nmax_output_tokens = 1\n\n\
         [agents.scout]\nname = \"Scout\"\n",
    );

    let second = tempfile::tempdir().unwrap();
    deployment_toml(
        second.path(),
        "[model]\ndefault_provider = \"p\" # same pair\ndefault_model = \"m\"\n\n\
         [[providers]]\nprovider_id = \"p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://p.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"m\"\ncontext_window = 1\nmax_output_tokens = 1\n\n\
         [agents.scout]\n# same name\nname = \"Scout\"\n",
    );

    let env = BTreeMap::new();
    let first = load_publication(first.path(), &env, None).unwrap();
    let second = load_publication(second.path(), &env, None).unwrap();

    assert_eq!(first.digest().unwrap(), second.digest().unwrap());
}

#[test]
fn an_omitted_name_and_an_explicit_table_name_hash_alike() {
    let omitted = tempfile::tempdir().unwrap();
    deployment_toml(omitted.path(), "[agents.scout]\n");

    let explicit = tempfile::tempdir().unwrap();
    deployment_toml(explicit.path(), "[agents.scout]\nname = \"scout\"\n");

    let env = BTreeMap::new();
    let omitted = load_publication(omitted.path(), &env, None).unwrap();
    let explicit = load_publication(explicit.path(), &env, None).unwrap();

    assert_eq!(omitted.digest().unwrap(), explicit.digest().unwrap());
}

#[test]
fn agent_env_names_never_appear_in_overridden_paths() {
    let root = tempfile::tempdir().unwrap();
    let env = BTreeMap::from([
        ("RSIA_AGENT_NAME".to_string(), "Nope".to_string()),
        ("RSIA_AGENT_MODEL_MODEL".to_string(), "nope".to_string()),
    ]);
    let snapshot = load_publication(root.path(), &env, None).unwrap();
    assert!(snapshot.overridden_paths.is_empty());

    deployment_toml(
        root.path(),
        "[model]\ndefault_provider = \"p\"\ndefault_model = \"disk\"\n\n\
         [[providers]]\nprovider_id = \"p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://p.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"disk\"\ncontext_window = 1\nmax_output_tokens = 1\n\
         [[providers.models]]\nmodel = \"m\"\ncontext_window = 1\nmax_output_tokens = 1\n",
    );
    let env = BTreeMap::from([("RSIA_MODEL_DEFAULT_MODEL".to_string(), "m".to_string())]);
    let snapshot = load_publication(root.path(), &env, None).unwrap();
    assert_eq!(snapshot.overridden_paths, vec!["model.default_model"]);
}

#[test]
fn deployment_layer_from_toml_rejects_runtime_keys() {
    let error = deployment_layer_from_toml("generation = 3\n").unwrap_err();

    assert_eq!(error.field(), Some("generation"));
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn a_content_override_replaces_config_toml_including_agents() {
    let root = tempfile::tempdir().unwrap();
    deployment_toml(root.path(), "[agents.ondisk]\nname = \"OnDisk\"\n");
    let layer = deployment_layer_from_toml("[agents.scout]\nname = \"FromContent\"\n").unwrap();

    let snapshot = load_publication(root.path(), &BTreeMap::new(), Some(&layer)).unwrap();

    assert_eq!(snapshot.agents().len(), 1);
    assert_eq!(snapshot.agents()[&id()].name, "FromContent");
}

#[test]
fn a_missing_config_toml_uses_the_builtin_deployment() {
    let root = tempfile::tempdir().unwrap();

    let snapshot = load_publication(root.path(), &BTreeMap::new(), None).unwrap();

    assert_eq!(snapshot.deployment.schema, DEPLOYMENT_SCHEMA);
    assert_eq!(snapshot.deployment.model, None);
    assert!(snapshot.deployment.providers.is_empty());
    assert!(snapshot.agents().is_empty());
}

#[test]
fn an_empty_agent_list_still_reports_deployment_env_overrides() {
    let root = tempfile::tempdir().unwrap();
    deployment_toml(
        root.path(),
        "[[providers]]\nprovider_id = \"env-p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://env-p.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"env-m\"\ncontext_window = 1\nmax_output_tokens = 1\n",
    );
    let env = BTreeMap::from([
        (
            "RSIA_MODEL_DEFAULT_PROVIDER".to_string(),
            "env-p".to_string(),
        ),
        ("RSIA_MODEL_DEFAULT_MODEL".to_string(), "env-m".to_string()),
    ]);

    let snapshot = load_publication(root.path(), &env, None).unwrap();

    assert!(snapshot.agents().is_empty());
    assert_eq!(
        snapshot.overridden_paths,
        vec![
            "model.default_model".to_string(),
            "model.default_provider".to_string(),
        ]
    );
    let model = snapshot.deployment.model.unwrap();
    assert_eq!(model.default_provider, "env-p");
    assert_eq!(model.default_model, "env-m");
}

#[test]
fn an_incomplete_env_only_deployment_names_the_field() {
    let root = tempfile::tempdir().unwrap();
    let env = BTreeMap::from([("RSIA_MODEL_DEFAULT_MODEL".to_string(), "env-m".to_string())]);

    let error = load_publication(root.path(), &env, None).unwrap_err();

    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field(), Some("model.default_provider"));
    assert!(error.message.contains("default_provider"));
}

#[test]
fn workspace_and_prose_files_are_not_part_of_the_publication() {
    let clean = tempfile::tempdir().unwrap();
    deployment_toml(clean.path(), "[agents.scout]\nname = \"Scout\"\n");

    let noisy = tempfile::tempdir().unwrap();
    deployment_toml(noisy.path(), "[agents.scout]\nname = \"Scout\"\n");
    let workspace = noisy.path().join("workspaces").join("other");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("WORKSPACE.md"), "---\nbogus: 1\n---\n").unwrap();
    std::fs::write(noisy.path().join("USER.md"), "---\nbogus: 1\n---\n").unwrap();
    std::fs::write(noisy.path().join("SOUL.md"), "---\nbogus: 1\n---\n").unwrap();

    let env = BTreeMap::new();
    let clean = load_publication(clean.path(), &env, None).unwrap();
    let noisy = load_publication(noisy.path(), &env, None).unwrap();

    assert_eq!(clean.digest().unwrap(), noisy.digest().unwrap());
}

#[test]
fn map_and_array_forms_share_a_digest_and_keep_author_order() {
    let map_root = tempfile::tempdir().unwrap();
    std::fs::write(
        map_root.path().join("config.toml"),
        "[mcp.servers.zeta]\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\n\n\
         [mcp.servers.alpha]\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\n",
    )
    .unwrap();
    let array_root = tempfile::tempdir().unwrap();
    std::fs::write(
        array_root.path().join("config.toml"),
        "[[mcp.servers]]\nname = \"zeta\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\n\n\
         [[mcp.servers]]\nname = \"alpha\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\n",
    )
    .unwrap();

    let env = BTreeMap::new();
    let map = load_publication(map_root.path(), &env, None).unwrap();
    let array = load_publication(array_root.path(), &env, None).unwrap();
    let names: Vec<&str> = map
        .deployment
        .mcp
        .as_ref()
        .unwrap()
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, vec!["zeta", "alpha"]);
    assert_eq!(map.digest().unwrap(), array.digest().unwrap());
}
