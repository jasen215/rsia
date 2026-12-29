#![allow(dead_code, unused_imports)]
use std::collections::BTreeMap;

use rsia_core::config::publication::{PublicationSnapshot, byte_digest, cold_paths};
use rsia_core::config::{
    AgentConfig, AgentDefaults, DEPLOYMENT_SCHEMA, DeploymentConfig, ProviderConfig, RetryPolicy,
    TuiConfig, TuiKeybindings, TuiTheme, WorkspaceMode, load_publication,
};
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::AgentId;

fn agent(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        workspace_mode: WorkspaceMode::Follow,
        default_workspace_id: None,
        default_workspace: None,
        default_preset_id: None,
        allowed_preset_ids: vec![],
        model: None,
        route: None,
        allowed_provider_ids: Vec::new(),
        max_tool_rounds: None,
        budget: None,
        session_budget: None,
        git_author: None,
        security_profile: None,
        max_security_profile: None,
    }
}

fn deployment() -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: DEPLOYMENT_SCHEMA.into(),
        model: None,
        context_budget: None,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![],
        agents: BTreeMap::new(),
        model_aliases: BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

fn id() -> AgentId {
    AgentId::parse("scout").unwrap()
}

#[test]
fn digest_is_prefixed_and_stable_for_the_same_snapshot() {
    let mut agents = BTreeMap::new();
    agents.insert(id(), agent("Scout"));
    let snapshot = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents,
            ..deployment()
        },
        overridden_paths: vec![],
    };
    let first = snapshot.digest().unwrap();
    assert!(first.starts_with("sha256:"));
    assert_eq!(first.len(), 71);
    let hex = first
        .strip_prefix("sha256:")
        .expect("the prefix is present");
    assert_eq!(hex.len(), 64);
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "the digest body must be 64 lowercase hex characters"
    );
    assert_eq!(first, snapshot.digest().unwrap());
}

#[test]
fn overridden_paths_do_not_change_the_digest() {
    let deployment = deployment();
    let without = PublicationSnapshot {
        deployment: deployment.clone(),
        overridden_paths: vec![],
    };
    let with = PublicationSnapshot {
        deployment,
        overridden_paths: vec!["model.default_model".into(), "sandbox.backend".into()],
    };
    assert_eq!(without.digest().unwrap(), with.digest().unwrap());
}

#[test]
fn a_semantic_agent_value_changes_the_digest() {
    let first = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents: [(id(), agent("Scout"))].into(),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    let second = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents: [(id(), agent("Renamed"))].into(),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    assert_ne!(first, second);
}

#[test]
fn a_default_agent_changes_the_digest() {
    let agents = BTreeMap::from([(id(), agent("Scout"))]);
    let first = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents: agents.clone(),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    let second = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agent: Some(AgentDefaults {
                default_agent: Some(id()),
            }),
            agents,
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    assert_ne!(first, second);
}

#[test]
fn an_empty_agent_table_hashes_like_absence() {
    let absent = PublicationSnapshot {
        deployment: deployment(),
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    let empty = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agent: Some(AgentDefaults::default()),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    assert_eq!(absent, empty);
}

#[test]
fn the_tool_round_limit_changes_the_digest() {
    let mut limited = agent("Scout");
    limited.max_tool_rounds = Some(3);
    let first = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents: [(id(), agent("Scout"))].into(),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    let second = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            agents: [(id(), limited)].into(),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    assert_ne!(first, second);
}

#[test]
fn byte_digest_is_the_raw_file_hash() {
    assert_eq!(
        byte_digest(b""),
        format!(
            "sha256:{}",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
    );
}

#[test]
fn a_non_finite_jitter_ratio_is_config_invalid() {
    for jitter_ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let deployment = DeploymentConfig {
            shell: None,
            providers: vec![ProviderConfig {
                provider_id: "provider".into(),
                kind: "openai_compatible".into(),
                base_url: "https://example.test/v1".into(),
                models: vec![],
                secret_ref: None,
                oauth: None,
                native_compaction: None,
                compat: Default::default(),
                timeouts: Default::default(),
                retry: RetryPolicy {
                    jitter_ratio,
                    ..RetryPolicy::default()
                },
            }],
            ..deployment()
        };
        let snapshot = PublicationSnapshot {
            deployment,
            overridden_paths: vec![],
        };
        let error = snapshot
            .digest()
            .expect_err("a non-finite jitter ratio must not hash");
        assert_eq!(
            error.field(),
            Some("providers.0.retry.jitter_ratio"),
            "the error names the offending field"
        );
    }
}

#[test]
fn cold_paths_name_only_changed_sandbox_fields() {
    let baseline = SandboxConfig::default();
    let mut changed = baseline.clone();
    changed.backend = rsia_core::sandbox::BackendPreference::Bubblewrap;
    assert_eq!(cold_paths(&changed, &baseline), vec!["sandbox.backend"]);
    assert!(cold_paths(&baseline, &baseline).is_empty());
}

#[test]
fn the_digest_accepts_a_deployment_with_an_agent() {
    let source = DeploymentConfig {
        shell: None,
        schema: "rsia.deployment/v1".to_owned(),
        model: Some(rsia_core::config::ModelDefault {
            default_provider: "provider".to_owned(),
            default_model: "model".to_owned(),
        }),
        context_budget: Some(rsia_core::config::ContextBudgetTable::default()),
        sandbox: Some(rsia_core::sandbox::SandboxTable::default()),
        ssh: None,
        git: None,
        mcp: Some(
            serde_yaml_ng::from_str("servers:\n  - name: srv\n    command: [\"/bin/sh\"]\n")
                .expect("mcp config"),
        ),
        permissions: Some(rsia_core::config::PermissionsTable::default()),
        channels: None,
        providers: vec![ProviderConfig {
            provider_id: "provider".to_owned(),
            kind: "openai_compatible".to_owned(),
            base_url: "https://example.test/v1".to_owned(),
            models: Vec::new(),
            secret_ref: None,
            oauth: None,
            native_compaction: None,
            compat: Default::default(),
            timeouts: Default::default(),
            retry: Default::default(),
        }],
        agents: [(id(), agent("Scout"))].into(),
        model_aliases: BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    };
    let digest = PublicationSnapshot {
        deployment: source,
        overridden_paths: vec![],
    }
    .digest()
    .expect("the deployment projects");
    assert!(digest.starts_with("sha256:"));
}

#[test]
fn a_tui_keybinding_change_changes_the_digest() {
    let with_bindings = |text: &str| {
        PublicationSnapshot {
            deployment: DeploymentConfig {
                shell: None,
                tui: Some(TuiConfig {
                    keybindings: TuiKeybindings(
                        [("view.clear".to_owned(), vec![text.to_owned()])].into(),
                    ),
                    theme: TuiTheme::Auto,
                    notifications: true,
                }),
                ..deployment()
            },
            overridden_paths: vec![],
        }
        .digest()
        .expect("the deployment projects")
    };
    assert_ne!(with_bindings("alt+l"), with_bindings("alt+k"));
}

#[test]
fn defaulted_tui_fields_hash_like_no_tui_table() {
    let digest_of = |text: Option<&str>| {
        let root = tempfile::tempdir().unwrap();
        if let Some(text) = text {
            std::fs::write(root.path().join("config.toml"), text).unwrap();
        }
        PublicationSnapshot {
            deployment: rsia_core::config::load_deployment(root.path()).unwrap(),
            overridden_paths: vec![],
        }
        .digest()
        .unwrap()
    };
    assert_eq!(digest_of(None), digest_of(Some("[tui]\n")));
    assert_eq!(
        digest_of(None),
        digest_of(Some("[tui]\ntheme = \"auto\"\n"))
    );
    assert_ne!(
        digest_of(None),
        digest_of(Some("[tui]\ntheme = \"dark\"\n"))
    );
    assert_eq!(
        digest_of(None),
        digest_of(Some("[tui]\nnotifications = true\n"))
    );
    assert_ne!(
        digest_of(None),
        digest_of(Some("[tui]\nnotifications = false\n"))
    );
}

#[test]
fn an_mcp_table_change_changes_the_digest() {
    let mcp: rsia_core::config::McpConfig = toml::from_str(
        r#"
[[servers]]
name = "github"
command = ["/bin/sh"]
"#,
    )
    .expect("mcp config");
    let snapshot = |mcp| PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            mcp,
            ..deployment()
        },
        overridden_paths: vec![],
    };
    let absent = snapshot(None).digest().unwrap();
    let present = snapshot(Some(mcp.clone())).digest().unwrap();
    assert_ne!(absent, present, "an MCP change must change the digest");

    let mut disabled = mcp;
    disabled.servers[0].enabled = false;
    assert_ne!(
        present,
        snapshot(Some(disabled)).digest().unwrap(),
        "every MCP field participates in the digest"
    );
}

#[test]
fn a_telegram_only_channel_configuration_advances_the_digest() {
    let channels: rsia_core::config::ChannelsConfig = toml::from_str(
        "[telegram]\nenabled = true\n\n\
         [telegram.pa]\nagent_id = \"scout\"\nworkspace_id = \"workspace-a\"\n\
         bot_token_ref = \"keychain:channel-telegram-pa\"\n",
    )
    .expect("one Telegram bot");
    let absent = PublicationSnapshot {
        deployment: deployment(),
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    let present = PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            channels: Some(channels),
            ..deployment()
        },
        overridden_paths: vec![],
    }
    .digest()
    .unwrap();
    assert_ne!(absent, present);
}

#[test]
fn an_alias_table_change_changes_the_digest_and_an_empty_table_is_absent() {
    let dir = tempfile::tempdir().unwrap();
    let write = |text: &str| std::fs::write(dir.path().join("config.toml"), text).unwrap();
    let with = |model: &str| {
        format!(
            "[model_aliases.fast]\nprovider_id = \"p\"\nmodel = \"{model}\"\n\
         [[providers]]\nprovider_id = \"p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://example.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"a\"\ncontext_window = 1\nmax_output_tokens = 1\n\
         [[providers.models]]\nmodel = \"b\"\ncontext_window = 1\nmax_output_tokens = 1\n"
        )
    };

    write("# no alias table\n");
    let absent = load_publication(dir.path(), &BTreeMap::new(), None).unwrap();
    write("");
    let empty = load_publication(dir.path(), &BTreeMap::new(), None).unwrap();
    assert_eq!(absent.digest().unwrap(), empty.digest().unwrap());

    write(&with("a"));
    let first = load_publication(dir.path(), &BTreeMap::new(), None).unwrap();
    write(&with("b"));
    let second = load_publication(dir.path(), &BTreeMap::new(), None).unwrap();
    assert_ne!(first.digest().unwrap(), second.digest().unwrap());
}
