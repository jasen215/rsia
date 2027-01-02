#![allow(dead_code, unused_imports)]
//! Operator SSH git remotes: loading, cross-validation, and digest (spec 258).

use std::collections::BTreeMap;
use std::fs;

use rsia_core::config::publication::PublicationSnapshot;
use rsia_core::config::{
    DEPLOYMENT_SCHEMA, DeploymentConfig, GitConfig, GitRemoteConfig, load_deployment,
};

fn write_profile(root: &std::path::Path, address: &str) {
    let identity = root.join("id_ed25519");
    let known = root.join("known_hosts");
    fs::write(&identity, b"key").unwrap();
    fs::write(&known, b"host ssh-ed25519 AAAA\n").unwrap();
    fs::write(
        root.join("config.toml"),
        format!(
            r#"
[ssh.hosts.github]
address = "{address}"
user = "git"
port = 22
identity_file = "{}"
known_hosts = "{}"
timeout_ms = 30000
"#,
            identity.display(),
            known.display()
        ),
    )
    .unwrap();
}

fn append_remote(root: &std::path::Path, url: &str, ssh_host: &str) {
    let mut text = fs::read_to_string(root.join("config.toml")).unwrap();
    text.push_str(&format!(
        r#"
[git.remotes.origin]
url = "{url}"
ssh_host = "{ssh_host}"
"#
    ));
    fs::write(root.join("config.toml"), text).unwrap();
}

#[test]
fn a_configured_remote_resolves_from_config_toml() {
    let root = tempfile::tempdir().unwrap();
    write_profile(root.path(), "github.com");
    append_remote(root.path(), "git@github.com:jasen215/rsia.git", "github");

    let deployment = load_deployment(root.path()).unwrap();
    let remotes = deployment.git_remotes().unwrap();
    let remote = remotes.get("origin").expect("the remote is present");
    assert_eq!(remote.id, "origin");
    assert_eq!(remote.url.text, "git@github.com:jasen215/rsia.git");
    assert_eq!(remote.url.host, "github.com");
    assert_eq!(remote.url.port, 22);
    assert_eq!(remote.url.user, "git");
    assert_eq!(remote.url.path, "jasen215/rsia.git");
    assert_eq!(remote.ssh_host.id, "github");
}

#[test]
fn load_deployment_rejects_a_remote_without_its_profile() {
    let root = tempfile::tempdir().unwrap();
    write_profile(root.path(), "github.com");
    append_remote(root.path(), "git@github.com:jasen215/rsia.git", "missing");

    let error = load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("git.remotes.origin.ssh_host"));
}

#[test]
fn load_deployment_rejects_a_url_that_disagrees_with_the_profile() {
    let root = tempfile::tempdir().unwrap();
    write_profile(root.path(), "github.com");
    append_remote(root.path(), "git@gitlab.com:jasen215/rsia.git", "github");

    let error = load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("git.remotes.origin.url"));
}

#[test]
fn a_remote_change_advances_the_publication_digest() {
    let deployment = |url: &str| DeploymentConfig {
        shell: None,
        schema: DEPLOYMENT_SCHEMA.into(),
        model: None,
        context_budget: None,
        sandbox: None,
        ssh: None,
        git: Some(GitConfig {
            remotes: BTreeMap::from([(
                "origin".to_owned(),
                GitRemoteConfig {
                    url: url.to_owned(),
                    ssh_host: "github".to_owned(),
                },
            )]),
        }),
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![],
        agents: Default::default(),
        model_aliases: Default::default(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    };
    let first = PublicationSnapshot {
        deployment: deployment("git@github.com:jasen215/rsia.git"),
        overridden_paths: vec![],
    };
    let second = PublicationSnapshot {
        deployment: deployment("git@github.com:jasen215/rsia-other.git"),
        overridden_paths: vec![],
    };
    assert_ne!(first.digest().unwrap(), second.digest().unwrap());
}
