#![allow(dead_code, unused_imports)]
//! The read-only deployment projection `rsia init` reads (spec 134).
//!
//! The tests sit in a `config_view` module so `cargo nextest run -p
//! rsia-provider config_view` selects them by test name.

mod config_view {
    use rsia_protocol::{AgentId, PresetId};
    use rsia_provider::config::{AgentWorkspaceMode, DeploymentReadError, read_deployment};

    #[test]
    fn reads_the_canonical_init_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\
[model]
default_provider = \"moonshot\"
default_model = \"kimi\"

[[providers]]
provider_id = \"moonshot\"
kind = \"openai_compatible\"
base_url = \"https://api.moonshot.cn/v1\"
secret_ref = \"keychain:moonshot\"

[[providers.models]]
model = \"kimi\"
context_window = 131072
max_output_tokens = 8192
",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        assert_eq!(view.default_provider.as_deref(), Some("moonshot"));
        assert_eq!(view.default_model.as_deref(), Some("kimi"));
        assert_eq!(view.providers.len(), 1);
        assert_eq!(view.providers[0].provider_id, "moonshot");
        assert_eq!(view.providers[0].base_url, "https://api.moonshot.cn/v1");
        assert_eq!(
            view.providers[0].secret_ref.as_deref(),
            Some("keychain:moonshot")
        );
        assert_eq!(view.providers[0].models, ["kimi"]);
        assert!(view.agents.is_empty());
    }

    #[test]
    fn an_absent_file_is_none_and_a_corrupt_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_deployment(&dir.path().join("config.toml")).unwrap(),
            None
        );
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[model\n").unwrap();
        assert!(matches!(
            read_deployment(&path),
            Err(DeploymentReadError::Parse(_))
        ));
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[model]\ndefault_model = \"m\"\n[sandbox]\nmode = \"strict\"\n",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        assert_eq!(view.default_model.as_deref(), Some("m"));
        assert_eq!(view.default_provider, None);
        assert!(view.providers.is_empty());
    }

    #[test]
    fn the_view_reads_agents_and_defaults_an_absent_name_to_the_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[model]\ndefault_provider = \"p\"\ndefault_model = \"m\"\n[agents.scout]\n",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        let id = AgentId::parse("scout").unwrap();
        assert_eq!(view.agents[&id].name, "scout");
        assert_eq!(view.agents[&id].workspace_mode, AgentWorkspaceMode::Follow);
        std::fs::write(&path, "[agents.scout]\nname = \"\"\n").unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        assert_eq!(view.agents[&id].name, "scout");
    }

    #[test]
    fn the_view_keeps_explicit_agent_keys_and_ignores_unknown_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\
[agents.scout]
name = \"Scout\"
workspace_mode = \"fixed\"
default_workspace_id = \"repo\"
default_preset_id = \"01JCE7Y8Z6QK4M2N8V3T5B9X20\"
allowed_preset_ids = [\"01JCE7Y8Z6QK4M2N8V3T5B9X21\"]
role = \"researcher\"
agent_id = \"ignored\"
",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        let id = AgentId::parse("scout").unwrap();
        let agent = &view.agents[&id];
        assert_eq!(agent.name, "Scout");
        assert_eq!(agent.workspace_mode, AgentWorkspaceMode::Fixed);
        assert_eq!(
            agent.default_workspace_id.as_ref().map(|id| id.as_str()),
            Some("repo")
        );
        assert_eq!(agent.default_preset_id, Some(PresetId::standard()));
        assert_eq!(agent.allowed_preset_ids, vec![PresetId::minimal()]);
    }

    #[test]
    fn a_malformed_agent_entry_is_a_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[agents.scout]\nworkspace_mode = \"sometimes\"\n").unwrap();
        assert!(matches!(
            read_deployment(&path),
            Err(DeploymentReadError::Parse(_))
        ));
    }

    #[test]
    fn projects_aliases_and_answers_the_model_catalog() {
        use rsia_core::config::ModelCatalog;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\
[model_aliases.fast]
provider_id = \"moonshot\"
model = \"kimi\"

[[providers]]
provider_id = \"moonshot\"
kind = \"openai_compatible\"
base_url = \"https://api.moonshot.cn/v1\"

[[providers.models]]
model = \"kimi\"
context_window = 131072
max_output_tokens = 8192
",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        assert_eq!(view.model_aliases["fast"].model, "kimi");
        assert!(view.provider_exists("moonshot"));
        assert!(view.has_model("moonshot", "kimi"));
        assert!(!view.has_model("moonshot", "fast"));
    }

    #[test]
    fn reads_mcp_servers_from_the_array_shape() {
        let text = r#"
[[mcp.servers]]
name = "alpha"
transport = "http"
url = "https://alpha.test/mcp"
bearer_token = "keychain:alpha"

[[mcp.servers]]
name = "beta"
url = "https://beta.test/mcp"
"#;
        let view =
            rsia_provider::config::parse_deployment(text, std::path::Path::new("config.toml"))
                .expect("a valid deployment");
        assert_eq!(
            view.mcp_server("alpha")
                .and_then(|s| s.bearer_token.as_deref()),
            Some("keychain:alpha")
        );
        assert_eq!(view.mcp_servers.len(), 2);
        assert_eq!(
            view.mcp_server("beta")
                .and_then(|s| s.bearer_token.as_deref()),
            None
        );
        assert!(view.mcp_server("gamma").is_none());
    }

    #[test]
    fn reads_mcp_servers_from_the_table_shape() {
        let text = r#"
[mcp.servers.remote]
transport = "http"
url = "https://remote.test/mcp"
bearer_token = "store:providers/remote"
"#;
        let view =
            rsia_provider::config::parse_deployment(text, std::path::Path::new("config.toml"))
                .expect("a valid deployment");
        assert_eq!(
            view.mcp_server("remote")
                .and_then(|s| s.bearer_token.as_deref()),
            Some("store:providers/remote")
        );
    }

    #[test]
    fn a_malformed_mcp_servers_value_is_a_parse_error() {
        let text = "[mcp]\nservers = \"nope\"\n";
        assert!(matches!(
            rsia_provider::config::parse_deployment(text, std::path::Path::new("config.toml")),
            Err(rsia_provider::config::DeploymentReadError::Parse(_))
        ));
    }
    #[test]
    fn the_view_projects_the_oauth_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\
[[providers]]
provider_id = \"p\"
kind = \"openai_compatible\"
base_url = \"https://api.example/v1\"
secret_ref = \"keychain:p\"

[providers.oauth]
authorization_url = \"https://auth.example/authorize\"
token_url = \"https://auth.example/token\"
client_id = \"rsia\"
scopes = [\"read\", \"write\"]
device_authorization_url = \"https://auth.example/device\"

[[providers.models]]
model = \"m\"
",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        let oauth = view.providers[0].oauth.as_ref().expect("oauth projected");
        assert_eq!(oauth.authorization_url, "https://auth.example/authorize");
        assert_eq!(oauth.token_url, "https://auth.example/token");
        assert_eq!(oauth.client_id, "rsia");
        assert_eq!(oauth.scopes, ["read", "write"]);
        assert_eq!(
            oauth.device_authorization_url.as_deref(),
            Some("https://auth.example/device")
        );
        assert_eq!(oauth.revocation_url, None);
    }

    #[test]
    fn the_view_reports_agent_security_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\
[agent]
default_agent = \"scout\"

[agents.scout]
security_profile = \"read-only\"
max_security_profile = \"danger-full-access\"
",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        assert_eq!(view.default_agent, Some(AgentId::parse("scout").unwrap()));
        let agent = &view.agents[&AgentId::parse("scout").unwrap()];
        assert_eq!(agent.security_profile.as_deref(), Some("read-only"));
        assert_eq!(
            agent.max_security_profile.as_deref(),
            Some("danger-full-access")
        );
    }

    #[test]
    fn the_view_reports_the_permissions_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[permissions]\nworkspace_write = \"ask\"\nexternal = \"deny\"\n",
        )
        .unwrap();
        let view = read_deployment(&path).unwrap().unwrap();
        let permissions = view.permissions.as_ref().expect("permissions");
        assert_eq!(permissions.workspace_write.as_deref(), Some("ask"));
        assert_eq!(permissions.external.as_deref(), Some("deny"));
    }
}
