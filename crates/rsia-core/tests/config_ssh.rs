#![allow(dead_code, unused_imports)]
//! Operator SSH profile loading and publication digest (spec 259 §5.2).

use std::fs;

use rsia_core::config::publication::PublicationSnapshot;
use rsia_core::config::{DEPLOYMENT_SCHEMA, DeploymentConfig, load_deployment};

fn write_profile(root: &std::path::Path, address: &str) -> String {
    let identity = root.join("id_ed25519");
    let known = root.join("known_hosts");
    fs::write(&identity, b"key").unwrap();
    fs::write(&known, b"host ssh-ed25519 AAAA\n").unwrap();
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
    )
}

#[test]
fn a_configured_profile_resolves_from_config_toml() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("config.toml"),
        write_profile(root.path(), "github.com"),
    )
    .unwrap();
    let deployment = load_deployment(root.path()).unwrap();
    let profiles = deployment.ssh_profiles().unwrap();
    let host = profiles.get("github").expect("the profile is present");
    assert_eq!(host.address, "github.com");
    assert_eq!(host.user, "git");
    assert_eq!(host.port, 22);
}

#[test]
fn a_missing_identity_file_is_reported_at_runtime_not_at_load() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("config.toml"),
        write_profile(root.path(), "github.com"),
    )
    .unwrap();
    fs::remove_file(root.path().join("id_ed25519")).unwrap();
    let deployment = load_deployment(root.path()).unwrap();
    let host = deployment
        .ssh_profiles()
        .unwrap()
        .remove("github")
        .expect("the profile is present");
    let error = host.validate_files().unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("ssh.hosts.github.identity_file")
    );
}

#[test]
fn a_profile_change_advances_the_publication_digest() {
    let root = tempfile::tempdir().unwrap();
    let first = DeploymentConfig {
                    shell: None,
        schema: DEPLOYMENT_SCHEMA.into(),
        model: None,
        context_budget: None,
        sandbox: None,
        ssh: Some(
            serde_yaml_ng::from_str::<rsia_core::config::SshProfileTable>(&format!(
                "hosts:\n  github:\n    address: github.com\n    user: git\n    port: 22\n    identity_file: {}\n    known_hosts: {}\n    timeout_ms: 30000\n",
                root.path().join("id_ed25519").display(),
                root.path().join("known_hosts").display()
            ))
            .unwrap(),
        ),
        git: None,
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
    let mut second = first.clone();
    second
        .ssh
        .as_mut()
        .unwrap()
        .hosts
        .get_mut("github")
        .unwrap()
        .address = "gitlab.com".into();
    let first = PublicationSnapshot {
        deployment: first,
        overridden_paths: vec![],
    };
    let second = PublicationSnapshot {
        deployment: second,
        overridden_paths: vec![],
    };
    assert_ne!(first.digest().unwrap(), second.digest().unwrap());
}
