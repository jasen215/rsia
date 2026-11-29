use rsia_core::Capability;
use rsia_core::config::{McpConfig, McpServerConfig, McpTransportKind};

#[test]
fn defaults_and_both_env_forms_parse() {
    let text = r#"
[[servers]]
name = "github"
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
env = ["GITHUB_TOKEN", "FASTMCP_LOG_LEVEL=ERROR"]
enabled_tools = ["search_repositories"]
disabled_tools = ["delete_repository"]
capabilities = ["mcp_connect", "net_egress"]
"#;
    let config: McpConfig = toml::from_str(text).expect("mcp config");
    let server = &config.servers[0];
    assert!(server.enabled);
    assert_eq!(server.timeout_ms, 30_000);
    assert_eq!(server.max_output_bytes, 65_536);
    assert_eq!(server.env, vec!["GITHUB_TOKEN", "FASTMCP_LOG_LEVEL=ERROR"]);
    assert_eq!(server.enabled_tools, vec!["search_repositories"]);
    assert_eq!(server.disabled_tools, vec!["delete_repository"]);
}

#[test]
fn validation_reports_the_indexed_field_for_every_rule() {
    let cases: Vec<(McpServerConfig, &str)> = vec![
        (
            server_with(|s| s.name = "Bad".into()),
            "mcp.servers[0].name",
        ),
        (server_with(|s| s.command.clear()), "mcp.servers[0].command"),
        (
            server_with(|s| s.command = vec!["relative/path".into()]),
            "mcp.servers[0].command",
        ),
        (
            server_with(|s| s.env = vec!["BAD-NAME".into()]),
            "mcp.servers[0].env",
        ),
        (
            server_with(|s| s.env = vec!["FOO".into(), "FOO=bar".into()]),
            "mcp.servers[0].env",
        ),
        (
            server_with(|s| s.cwd = Some("../escape".into())),
            "mcp.servers[0].cwd",
        ),
        (
            server_with(|s| s.cwd = Some("/tmp/../etc".into())),
            "mcp.servers[0].cwd",
        ),
        (
            server_with(|s| s.timeout_ms = 999),
            "mcp.servers[0].timeout_ms",
        ),
        (
            server_with(|s| s.max_output_bytes = 1_048_577),
            "mcp.servers[0].max_output_bytes",
        ),
        (
            server_with(|s| s.enabled_tools = vec![String::new()]),
            "mcp.servers[0].enabled_tools",
        ),
    ];
    for (server, field) in cases {
        let error = McpConfig {
            servers: vec![server],
        }
        .validate()
        .unwrap_err();
        assert_eq!(error.field(), Some(field));
    }
}

#[test]
fn duplicate_server_names_and_too_many_servers_are_rejected() {
    let one = server_with(|_| {});
    let duplicate = McpConfig {
        servers: vec![one.clone(), one],
    }
    .validate()
    .unwrap_err();
    assert_eq!(duplicate.field(), Some("mcp.servers[1].name"));

    let many = McpConfig {
        servers: (0..9)
            .map(|i| server_with(|s| s.name = format!("s{i}")))
            .collect(),
    }
    .validate()
    .unwrap_err();
    assert_eq!(many.field(), Some("mcp.servers"));
}

#[test]
fn a_nul_byte_in_command_or_env_is_rejected_before_spawn() {
    for server in [
        server_with(|s| s.command = vec!["/bin/sh\0x".into()]),
        server_with(|s| s.env = vec!["TOKEN=a\0b".into()]),
    ] {
        assert!(
            McpConfig {
                servers: vec![server]
            }
            .validate()
            .is_err()
        );
    }
}

#[test]
fn capability_filter_and_disabled_branches_are_validated() {
    let cases: Vec<(McpServerConfig, &str)> = vec![
        (
            server_with(|s| {
                s.capabilities = vec![Capability::McpConnect, Capability::McpConnect];
            }),
            "mcp.servers[0].capabilities",
        ),
        (
            server_with(|s| s.capabilities = vec![Capability::NetEgress]),
            "mcp.servers[0].capabilities",
        ),
        (
            server_with(|s| {
                s.enabled_tools = (0..257).map(|i| format!("tool{i}")).collect();
            }),
            "mcp.servers[0].enabled_tools",
        ),
        (
            server_with(|s| {
                s.enabled = false;
                s.timeout_ms = 0;
            }),
            "mcp.servers[0].timeout_ms",
        ),
    ];
    for (server, field) in cases {
        let error = McpConfig {
            servers: vec![server],
        }
        .validate()
        .unwrap_err();
        assert_eq!(error.field(), Some(field));
    }
}

fn server_with(change: impl FnOnce(&mut McpServerConfig)) -> McpServerConfig {
    let mut server: McpServerConfig = toml::from_str(
        r#"
name = "srv"
command = ["/bin/sh"]
capabilities = ["mcp_connect"]
"#,
    )
    .expect("server config");
    change(&mut server);
    server
}

#[test]
fn a_mcp_table_reaches_the_deployment_and_unknown_server_keys_are_config_toml() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        r#"
[[mcp.servers]]
name = "github"
command = ["/bin/sh"]
capabilities = ["mcp_connect"]
"#,
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(root.path()).unwrap();
    assert_eq!(deployment.mcp.unwrap().servers[0].name, "github");

    std::fs::write(
        root.path().join("config.toml"),
        "[[mcp.servers]]\nname = \"x\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\ntypo = 1\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field(), Some("config.toml"));
    assert!(error.message.contains("typo"));
}

#[test]
fn trust_read_only_hints_defaults_false() {
    let server: McpServerConfig = toml::from_str(
        "name = \"srv\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\n",
    )
    .expect("server config");
    assert!(!server.trust_read_only_hints);
    let serialized = toml::to_string(&server).expect("serialized server");
    assert!(
        !serialized.contains("trust_read_only_hints"),
        "{serialized}"
    );

    let trusted: McpServerConfig = toml::from_str(
        "name = \"srv\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\"]\ntrust_read_only_hints = true\n",
    )
    .expect("server config");
    assert!(trusted.trust_read_only_hints);
    let serialized = toml::to_string(&trusted).expect("serialized server");
    assert!(
        serialized.contains("trust_read_only_hints = true"),
        "{serialized}"
    );

    let baseline = Some(McpConfig {
        servers: vec![server_with(|_| {})],
    });
    let changed = Some(McpConfig {
        servers: vec![server_with(|s| s.trust_read_only_hints = true)],
    });
    assert_eq!(
        rsia_core::config::publication::mcp_cold_paths(&changed, &baseline),
        vec!["mcp.servers"]
    );
}

#[test]
fn an_empty_mcp_table_normalizes_to_absent_and_cold_paths_compare_the_option() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[mcp]\nservers = []\n").unwrap();
    let empty = rsia_core::config::load_deployment(root.path()).unwrap();
    assert!(empty.mcp.is_none());

    let baseline: Option<McpConfig> = None;
    let changed = Some(McpConfig {
        servers: vec![server_with(|s| s.enabled_tools = vec!["a".into()])],
    });
    assert_eq!(
        rsia_core::config::publication::mcp_cold_paths(&changed, &baseline),
        vec!["mcp.servers"]
    );
    assert!(rsia_core::config::publication::mcp_cold_paths(&baseline, &baseline).is_empty());
}

#[test]
fn a_map_form_entry_takes_its_key_as_the_name() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        r#"
[mcp.servers.github]
command = ["/bin/sh"]
capabilities = ["mcp_connect"]
"#,
    )
    .unwrap();

    let deployment = rsia_core::config::load_deployment(root.path()).unwrap();
    let server = &deployment.mcp.unwrap().servers[0];
    assert_eq!(server.name, "github");
    assert!(server.enabled);
    assert_eq!(server.timeout_ms, 30_000);
    assert_eq!(server.max_output_bytes, 65_536);
}

#[test]
fn a_map_form_name_must_match_its_key() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.github]\nname = \"other\"\ncommand = [\"/bin/sh\"]\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers.github.name"));
}

#[test]
fn a_map_form_value_must_be_a_table() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[mcp.servers]\nx = 1\n").unwrap();
    let error = rsia_core::config::load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers.x"));
    assert!(error.message.contains("expected a table"));
}

#[test]
fn a_map_form_key_must_match_the_server_name_rule() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.Bad]\ncommand = [\"/bin/sh\"]\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers.Bad"));
}

#[test]
fn an_unknown_key_inside_a_map_entry_stays_a_config_toml_error() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.github]\ncommand = [\"/bin/sh\"]\ntypo = 1\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(root.path()).unwrap_err();
    assert_eq!(error.field(), Some("config.toml"));
    assert!(error.message.contains("typo"));
}

#[test]
fn omitted_capabilities_derive_the_stdio_minimum() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.github]\ncommand = [\"/bin/sh\"]\n",
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(root.path()).unwrap();
    let server = &deployment.mcp.unwrap().servers[0];
    assert_eq!(
        server.effective_capabilities(),
        vec![Capability::McpConnect]
    );
}

#[test]
fn an_explicit_empty_capability_list_derives_the_stdio_minimum() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.github]\ncommand = [\"/bin/sh\"]\ncapabilities = []\n",
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(root.path()).unwrap();
    let server = &deployment.mcp.unwrap().servers[0];
    assert_eq!(
        server.effective_capabilities(),
        vec![Capability::McpConnect]
    );
}

#[test]
fn an_explicit_capability_list_is_preserved() {
    let server: McpServerConfig = toml::from_str(
        "name = \"srv\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"mcp_connect\", \"fs_write\"]\n",
    )
    .unwrap();
    assert_eq!(
        server.effective_capabilities(),
        vec![Capability::McpConnect, Capability::FsWrite]
    );
}

#[test]
fn an_explicit_list_without_mcp_connect_is_rejected() {
    let server: McpServerConfig =
        toml::from_str("name = \"srv\"\ncommand = [\"/bin/sh\"]\ncapabilities = [\"fs_write\"]\n")
            .unwrap();
    let error = McpConfig {
        servers: vec![server],
    }
    .validate()
    .unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers[0].capabilities"));
}

#[test]
fn an_http_server_parses_with_derived_transport_and_defaults() {
    let text = r#"
[[servers]]
name = "remote"
url = "https://mcp.example.com/mcp"
bearer_token = "keychain:remote"
"#;
    let config: McpConfig = toml::from_str(text).expect("http config");
    let server = &config.servers[0];
    assert_eq!(server.transport, None);
    assert_eq!(server.resolved_transport(), McpTransportKind::Http);
    assert_eq!(server.url.as_deref(), Some("https://mcp.example.com/mcp"));
    assert_eq!(server.bearer_token.as_deref(), Some("keychain:remote"));
    assert!(server.enabled);
    assert_eq!(server.timeout_ms, 30_000);
    assert_eq!(
        server.effective_capabilities(),
        vec![Capability::McpConnect, Capability::NetEgress]
    );
    config.validate().expect("valid http config");
}

#[test]
fn a_name_keyed_http_server_needs_only_url() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[mcp.servers.remote]\nurl = \"https://mcp.example.com/mcp\"\n",
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(root.path()).unwrap();
    let server = &deployment.mcp.unwrap().servers[0];
    assert_eq!(server.name, "remote");
    assert_eq!(server.resolved_transport(), McpTransportKind::Http);
    assert_eq!(
        server.effective_capabilities(),
        vec![Capability::McpConnect, Capability::NetEgress]
    );
}

#[test]
fn every_transport_conflict_reports_the_conflicting_field() {
    let cases: Vec<(McpServerConfig, &str)> = vec![
        (
            server_with(|s| {
                s.command.clear();
                s.transport = Some(McpTransportKind::Http);
            }),
            "mcp.servers[0].url",
        ),
        (
            server_with(|s| {
                s.transport = Some(McpTransportKind::Http);
            }),
            "mcp.servers[0].command",
        ),
        (
            server_with(|s| {
                s.transport = Some(McpTransportKind::Http);
                s.command.clear();
                s.url = Some("https://x.test/mcp".into());
                s.env = vec!["FOO".into()];
            }),
            "mcp.servers[0].env",
        ),
        (
            server_with(|s| {
                s.transport = Some(McpTransportKind::Http);
                s.command.clear();
                s.url = Some("https://x.test/mcp".into());
                s.cwd = Some("/tmp".into());
            }),
            "mcp.servers[0].cwd",
        ),
        (
            server_with(|s| {
                s.transport = Some(McpTransportKind::Stdio);
                s.url = Some("https://x.test/mcp".into());
            }),
            "mcp.servers[0].url",
        ),
        (
            server_with(|s| {
                s.transport = Some(McpTransportKind::Stdio);
                s.bearer_token = Some("keychain:t".into());
            }),
            "mcp.servers[0].bearer_token",
        ),
        (
            server_with(|s| {
                s.url = Some("https://x.test/mcp".into());
            }),
            "mcp.servers[0].transport",
        ),
    ];
    for (server, field) in cases {
        let error = McpConfig {
            servers: vec![server],
        }
        .validate()
        .unwrap_err();
        assert_eq!(error.field(), Some(field));
    }
}

#[test]
fn http_url_policy_accepts_https_and_loopback_only() {
    for url in [
        "https://mcp.example.com/mcp",
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "http://localhost/mcp",
    ] {
        assert!(
            McpConfig {
                servers: vec![http_server(url)]
            }
            .validate()
            .is_ok(),
            "{url}"
        );
    }
    for url in [
        "http://example.com/mcp",
        "ftp://example.com/mcp",
        "https://user:pass@example.com/mcp",
        "https://example.com/mcp#frag",
        "not a url",
    ] {
        assert!(
            McpConfig {
                servers: vec![http_server(url)]
            }
            .validate()
            .is_err(),
            "{url}"
        );
    }
}

#[test]
fn bearer_tokens_and_http_capabilities_follow_the_matrix() {
    for token in ["keychain:remote", "store:providers/remote"] {
        assert!(
            McpConfig {
                servers: vec![http_server_with(|s| s.bearer_token = Some(token.into()))]
            }
            .validate()
            .is_ok(),
            "{token}"
        );
    }
    for token in [
        "plain-token",
        "env:MCP_TOKEN",
        "file:/run/secrets/mcp-token",
        "keychain:",
        "store:",
        "keychain:mcp token",
        "keychain:other",
        "store:providers/other",
    ] {
        assert!(
            McpConfig {
                servers: vec![http_server_with(|s| s.bearer_token = Some(token.into()))]
            }
            .validate()
            .is_err(),
            "{token}"
        );
    }
    let missing = http_server_with(|s| s.capabilities = vec![Capability::McpConnect]);
    let error = McpConfig {
        servers: vec![missing],
    }
    .validate()
    .unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers[0].capabilities"));
}

#[test]
fn a_stdio_server_serializes_without_transport_or_http_fields() {
    let yaml = serde_yaml_ng::to_string(&server_with(|_| {})).unwrap();
    assert!(!yaml.contains("transport"), "{yaml}");
    assert!(!yaml.contains("url"), "{yaml}");
    assert!(!yaml.contains("bearer_token"), "{yaml}");
}

#[test]
fn an_http_server_round_trips_with_its_transport_fields() {
    let server = http_server_with(|s| {
        s.transport = Some(McpTransportKind::Http);
        s.bearer_token = Some("keychain:remote".into());
    });
    let yaml = serde_yaml_ng::to_string(&server).unwrap();
    assert!(yaml.contains("transport: http"), "{yaml}");
    assert_eq!(
        serde_yaml_ng::from_str::<McpServerConfig>(&yaml).unwrap(),
        server
    );
}

#[test]
fn a_derived_http_transport_omits_the_transport_key_and_round_trips() {
    let server = http_server_with(|_| {});
    let yaml = serde_yaml_ng::to_string(&server).unwrap();
    assert!(!yaml.contains("transport"), "{yaml}");
    let back: McpServerConfig = serde_yaml_ng::from_str(&yaml).unwrap();
    assert_eq!(back.resolved_transport(), McpTransportKind::Http);
}

#[test]
fn a_http_server_accepts_an_optional_client_id() {
    let text = r#"
[[servers]]
name = "remote"
url = "https://mcp.example.com/mcp"
client_id = "client-123"
"#;
    let config: McpConfig = toml::from_str(text).expect("http config");
    let server = &config.servers[0];
    assert_eq!(server.client_id.as_deref(), Some("client-123"));
    config.validate().expect("valid http config with client_id");

    let yaml = serde_yaml_ng::to_string(server).unwrap();
    assert!(yaml.contains("client_id: client-123"), "{yaml}");
    let back: McpServerConfig = serde_yaml_ng::from_str(&yaml).unwrap();
    assert_eq!(back.client_id.as_deref(), Some("client-123"));

    let without = http_server_with(|_| {});
    let yaml = serde_yaml_ng::to_string(&without).unwrap();
    assert!(!yaml.contains("client_id"), "{yaml}");
}

#[test]
fn a_stdio_server_must_not_set_client_id() {
    let error = McpConfig {
        servers: vec![server_with(|s| s.client_id = Some("client-123".into()))],
    }
    .validate()
    .unwrap_err();
    assert_eq!(error.field(), Some("mcp.servers[0].client_id"));
}

#[test]
fn a_client_id_must_be_bounded_visible_ascii() {
    for client_id in [
        String::new(),
        "has space".into(),
        "x".repeat(1_025),
        "caf\u{e9}".into(),
    ] {
        let error = McpConfig {
            servers: vec![http_server_with(|s| s.client_id = Some(client_id.clone()))],
        }
        .validate()
        .unwrap_err();
        assert_eq!(
            error.field(),
            Some("mcp.servers[0].client_id"),
            "{client_id:?}"
        );
    }
    let max = "x".repeat(1_024);
    assert!(
        McpConfig {
            servers: vec![http_server_with(|s| s.client_id = Some(max))]
        }
        .validate()
        .is_ok()
    );
}

fn http_server(url: &str) -> McpServerConfig {
    http_server_with(|s| s.url = Some(url.into()))
}

fn http_server_with(change: impl FnOnce(&mut McpServerConfig)) -> McpServerConfig {
    let mut server: McpServerConfig = toml::from_str(
        r#"
name = "remote"
command = []
url = "https://mcp.example.com/mcp"
capabilities = ["mcp_connect", "net_egress"]
"#,
    )
    .expect("http server config");
    change(&mut server);
    server
}
