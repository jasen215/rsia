#![allow(dead_code, unused_imports)]
//! Semantic provider validation (spec 32 rules 2, 3; AC-7, AC-9, AC-17, AC-21).

use std::collections::BTreeMap;

use rsia_core::config::*;
use rsia_protocol::{AgentId, ErrorCode};
use rsia_provider::config::{
    ProviderCatalog, ProviderOAuthConfig, validate_deployment, validate_provider_configs,
};

fn spec(model: &str) -> ModelSpec {
    ModelSpec {
        model: model.into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn deployment_with_one_model() -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: DEPLOYMENT_SCHEMA.into(),
        context_budget: None,
        model: Some(ModelDefault {
            default_provider: "a".into(),
            default_model: "m".into(),
        }),
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![provider("a")],
        agents: BTreeMap::new(),
        model_aliases: BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

fn provider(id: &str) -> ProviderConfig {
    ProviderConfig {
        provider_id: id.into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![spec("m")],
        secret_ref: Some(format!("keychain:{id}")),
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

#[test]
fn accepts_multiple_providers() {
    validate_provider_configs(&[provider("a"), provider("b")]).unwrap();
}

#[test]
fn rejects_a_duplicate_provider_id() {
    let error = validate_provider_configs(&[provider("a"), provider("a")]).unwrap_err();
    assert_eq!(error.field(), Some("providers"));
    assert!(
        error.message.contains("provider a is not unique"),
        "{}",
        error.message
    );
}

#[test]
fn rejects_a_bad_provider_id() {
    for bad in ["", "Upper", "-x", "a b", &"a".repeat(65)] {
        let error = validate_provider_configs(&[provider(bad)]).unwrap_err();
        assert_eq!(error.field(), Some("providers.0.provider_id"), "{bad:?}");
    }
}

#[test]
fn rejects_a_url_with_userinfo_query_or_fragment() {
    let mut p = provider("a");
    for bad in [
        "/relative",
        "https://*******@example.test/v1",
        "https://example.test/v1?x=1",
        "https://example.test/v1#f",
        "ftp://example.test/v1",
        "https:///v1",
    ] {
        p.base_url = bad.into();
        assert_eq!(
            validate_provider_configs(&[p.clone()]).unwrap_err().field(),
            Some("providers.0.base_url"),
            "{bad}"
        );
    }
}

#[test]
fn rejects_empty_and_duplicate_models() {
    let mut p = provider("a");
    p.models.clear();
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.models")
    );
    p.models = vec![spec("m"), spec("m")];
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.models.1.model")
    );
    p.models = vec![spec(" m ")];
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.models.0.model")
    );
}

#[test]
fn zero_context_window_is_unspecified() {
    let mut provider = provider("a");
    provider.models[0].context_window = 0;
    assert!(validate_provider_configs(&[provider]).is_ok());
}

#[test]
fn zero_output_tokens_is_unspecified() {
    let mut p = provider("a");
    p.models[0].max_output_tokens = 0;
    assert!(validate_provider_configs(&[p]).is_ok());
}

#[test]
fn compat_defaults_match_the_model_limits_contract() {
    let compat = Compat::default();
    assert_eq!(compat.catalog_trust, CatalogTrust::Authoritative);
    assert!(compat.output_counts_in_window);
    assert_eq!(compat.context_window_header, None);
    assert_eq!(compat.max_completion_tokens_header, None);
    assert_eq!(compat.models_etag_header, None);
}

#[test]
fn compat_parses_the_new_keys() {
    let deployment: DeploymentConfig = toml::from_str(
        r#"
schema = "rsia.deployment/v1"
[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"
[providers.compat]
catalog_trust = "advisory"
output_counts_in_window = false
context_window_header = "x-grok-context-window"
max_completion_tokens_header = "x-grok-max-completion-tokens"
models_etag_header = "x-models-etag"
[[providers.models]]
model = "m"
context_window = 0
max_output_tokens = 8192
"#,
    )
    .expect("configuration parses");
    let compat = &deployment.providers[0].compat;
    assert_eq!(compat.catalog_trust, CatalogTrust::Advisory);
    assert!(!compat.output_counts_in_window);
    assert_eq!(
        compat.context_window_header.as_deref(),
        Some("x-grok-context-window")
    );
}

#[test]
fn a_configured_header_name_must_be_an_http_token() {
    for bad in ["", "x header", "x\theader", "x:y", "héader", "x\u{7f}"] {
        let mut p = provider("a");
        p.compat.context_window_header = Some(bad.into());
        assert_eq!(
            validate_provider_configs(&[p]).unwrap_err().field(),
            Some("providers.0.compat.context_window_header"),
            "{bad:?}"
        );
    }
    let mut p = provider("a");
    p.compat.models_etag_header = Some("x models".into());
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.compat.models_etag_header")
    );
}

#[test]
fn rejects_retry_and_timeout_bounds() {
    let mut p = provider("a");
    p.retry.max_retries = 11;
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.retry.max_retries")
    );
    p.retry.max_retries = 3;
    p.retry.base_delay_ms = 2_000;
    p.retry.max_delay_ms = 1_000;
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.retry")
    );
    p.retry = RetryPolicy::default();
    p.retry.jitter_ratio = 1.5;
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.retry.jitter_ratio")
    );
    p.retry = RetryPolicy::default();
    p.timeouts.connect_ms = 70_000;
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.timeouts")
    );
}

#[test]
fn secret_ref_prefixes_are_checked_but_keychain_is_accepted() {
    let mut p = provider("a");
    p.secret_ref = Some("vault:path".into());
    assert_eq!(
        validate_provider_configs(&[p.clone()]).unwrap_err().field(),
        Some("providers.0.secret_ref")
    );
    p.secret_ref = Some("keychain:a".into());
    validate_provider_configs(&[p]).unwrap();
}

#[test]
fn the_deployment_default_must_reference_a_configured_model() {
    let mut deployment = DeploymentConfig {
        shell: None,
        schema: DEPLOYMENT_SCHEMA.into(),
        context_budget: None,
        model: Some(ModelDefault {
            default_provider: "missing".into(),
            default_model: "m".into(),
        }),
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![provider("a")],
        agents: BTreeMap::new(),
        model_aliases: BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    };
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("model.default_provider")
    );
    deployment.model = Some(ModelDefault {
        default_provider: "a".into(),
        default_model: "other".into(),
    });
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("model.default_model")
    );
}

#[test]
fn the_catalog_answers_by_pair() {
    let direct = provider("a");
    let catalog = ProviderCatalog::new(std::slice::from_ref(&direct));
    assert!(catalog.provider_exists("a"));
    assert!(!catalog.provider_exists("b"));
    assert!(catalog.has_model("a", "m"));
    assert!(!catalog.has_model("a", "other"));
}

#[test]
fn unknown_schemes_are_config_invalid() {
    let mut p = provider("a");
    p.secret_ref = Some("sk-live".into());
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.secret_ref")
    );
}

#[test]
fn keychain_id_must_equal_its_own_provider() {
    let mut p = provider("a");
    p.secret_ref = Some("keychain:b".into());
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.secret_ref")
    );
}

#[test]
fn store_entry_must_match_the_owning_provider() {
    let mut p = provider("a");
    p.secret_ref = Some("store:providers/b".into());
    assert_eq!(
        validate_provider_configs(&[p]).unwrap_err().field(),
        Some("providers.0.secret_ref")
    );
}

fn provider_config_with_native_compaction(native_compaction: Option<bool>) -> ProviderConfig {
    ProviderConfig {
        native_compaction,
        ..provider("a")
    }
}

#[test]
fn native_compaction_true_is_a_config_error() {
    let config = provider_config_with_native_compaction(Some(true));
    let error = validate_provider_configs(&[config]).unwrap_err();
    assert_eq!(
        error.field(),
        Some("providers.0.native_compaction"),
        "the error must name the offending field"
    );
    assert!(error.message.contains("native compaction is not supported"));
}

#[test]
fn an_unknown_provider_kind_is_config_invalid() {
    let mut p = provider("a");
    p.kind = "anthropic".into();
    let err = validate_provider_configs(&[p]).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfigInvalid);
    assert_eq!(err.field(), Some("providers.0.kind"));
}

#[test]
fn native_compaction_absent_or_false_is_accepted() {
    assert!(validate_provider_configs(&[provider_config_with_native_compaction(None)]).is_ok());
    assert!(
        validate_provider_configs(&[provider_config_with_native_compaction(Some(false))]).is_ok()
    );
}

#[test]
fn an_agent_binding_a_missing_provider_names_the_provider_field() {
    let mut deployment = deployment_with_one_model();
    deployment.agents = BTreeMap::from([(
        AgentId::parse("scout").unwrap(),
        AgentConfig {
            name: "Scout".into(),
            workspace_mode: WorkspaceMode::Follow,
            default_workspace_id: None,
            default_workspace: None,
            default_preset_id: None,
            allowed_preset_ids: Vec::new(),
            model: Some(ModelBinding {
                provider_id: "gone".into(),
                model: "model".into(),
            }),
            route: None,
            allowed_provider_ids: Vec::new(),
            max_tool_rounds: None,
            budget: None,
            session_budget: None,
            git_author: None,
            security_profile: None,
            max_security_profile: None,
        },
    )]);
    let error = validate_deployment(&deployment).unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(
        error.field.as_deref(),
        Some("agents.scout.model.provider_id")
    );
    assert!(
        error.message.contains("gone"),
        "the message names the missing provider: {}",
        error.message
    );
}

#[test]
fn the_default_pair_is_checked_before_the_agents() {
    let mut deployment = deployment_with_one_model();
    deployment.model = Some(ModelDefault {
        default_provider: "missing".into(),
        default_model: "m".into(),
    });
    deployment.agents = BTreeMap::from([(
        AgentId::parse("scout").unwrap(),
        AgentConfig {
            name: "Scout".into(),
            workspace_mode: WorkspaceMode::Follow,
            default_workspace_id: None,
            default_workspace: None,
            default_preset_id: None,
            allowed_preset_ids: Vec::new(),
            model: Some(ModelBinding {
                provider_id: "gone".into(),
                model: "model".into(),
            }),
            route: None,
            allowed_provider_ids: Vec::new(),
            max_tool_rounds: None,
            budget: None,
            session_budget: None,
            git_author: None,
            security_profile: None,
            max_security_profile: None,
        },
    )]);
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("model.default_provider")
    );
}

#[test]
fn agents_are_validated_when_the_default_pair_is_absent() {
    let mut deployment = deployment_with_one_model();
    deployment.model = None;
    deployment.agents = BTreeMap::from([(
        AgentId::parse("scout").unwrap(),
        AgentConfig {
            name: "Scout".into(),
            workspace_mode: WorkspaceMode::Follow,
            default_workspace_id: None,
            default_workspace: None,
            default_preset_id: None,
            allowed_preset_ids: Vec::new(),
            model: Some(ModelBinding {
                provider_id: "a".into(),
                model: "m".into(),
            }),
            route: None,
            allowed_provider_ids: Vec::new(),
            max_tool_rounds: None,
            budget: None,
            session_budget: None,
            git_author: None,
            security_profile: None,
            max_security_profile: None,
        },
    )]);
    validate_deployment(&deployment).expect("a missing [model] does not skip agent validation");
    let scout = AgentId::parse("scout").unwrap();
    let entry = deployment
        .agents
        .get_mut(&scout)
        .expect("the scout entry exists");
    entry.model = Some(ModelBinding {
        provider_id: "gone".into(),
        model: "m".into(),
    });
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("agents.scout.model.provider_id")
    );
}

#[test]
fn an_empty_supported_list_is_rejected() {
    let mut deployment = deployment_with_one_model();
    deployment.providers[0].models[0].reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Low,
        supported: Some(Vec::new()),
    });
    let error = validate_deployment(&deployment).unwrap_err();
    assert_eq!(
        error.field(),
        Some("providers.0.models.0.reasoning.supported")
    );
    assert!(
        error.message.contains("must not be empty"),
        "{}",
        error.message
    );
}

#[test]
fn a_duplicate_supported_level_is_rejected() {
    let mut deployment = deployment_with_one_model();
    deployment.providers[0].models[0].reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Low,
        supported: Some(vec![ReasoningEffort::Low, ReasoningEffort::Low]),
    });
    let error = validate_deployment(&deployment).unwrap_err();
    assert_eq!(
        error.field(),
        Some("providers.0.models.0.reasoning.supported")
    );
    assert!(error.message.contains("listed twice"), "{}", error.message);
}

#[test]
fn a_model_alias_is_expanded_before_the_checks() {
    let mut deployment = deployment_with_one_model();
    deployment.providers[0].models.push(spec("other"));
    deployment.model = Some(ModelDefault {
        default_provider: "a".into(),
        default_model: "fast".into(),
    });
    deployment.model_aliases = BTreeMap::from([(
        "fast".into(),
        ModelBinding {
            provider_id: "a".into(),
            model: "other".into(),
        },
    )]);
    validate_deployment(&deployment).expect("the alias expands");
    deployment.model_aliases = BTreeMap::new();
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("model.default_model"),
        "without the table the token is unknown"
    );
}

#[test]
fn an_alias_under_another_provider_names_the_default_field() {
    let mut deployment = deployment_with_one_model();
    deployment.providers.push(provider("b"));
    deployment.model = Some(ModelDefault {
        default_provider: "a".into(),
        default_model: "fast".into(),
    });
    deployment.model_aliases = BTreeMap::from([(
        "fast".into(),
        ModelBinding {
            provider_id: "b".into(),
            model: "m".into(),
        },
    )]);
    assert_eq!(
        validate_deployment(&deployment).unwrap_err().field(),
        Some("model.default_model")
    );
}

fn oauth() -> ProviderOAuthConfig {
    ProviderOAuthConfig {
        authorization_url: "https://auth.example/authorize".into(),
        token_url: "https://auth.example/token".into(),
        client_id: "rsia".into(),
        scopes: vec!["read".into()],
        device_authorization_url: None,
        revocation_url: None,
    }
}

#[test]
fn an_oauth_table_needs_a_writable_secret_ref() {
    let mut provider = provider("a");
    provider.secret_ref = None;
    provider.oauth = Some(oauth());
    let error = validate_provider_configs(&[provider]).unwrap_err();
    assert_eq!(error.field(), Some("providers.0.secret_ref"));
    assert!(error.message.contains("oauth"), "{}", error.message);
}

#[test]
fn oauth_endpoints_are_https_or_loopback_http() {
    for url in [
        "http://auth.example/token",
        "ftp://auth.example/token",
        "https://auth.example/token?x=1",
    ] {
        let mut provider = provider("a");
        provider.oauth = Some(ProviderOAuthConfig {
            token_url: url.into(),
            ..oauth()
        });
        let error = validate_provider_configs(&[provider]).unwrap_err();
        assert_eq!(error.field(), Some("providers.0.oauth.token_url"));
    }
    let mut provider = provider("a");
    provider.oauth = Some(ProviderOAuthConfig {
        token_url: "http://127.0.0.1:8080/token".into(),
        ..oauth()
    });
    assert!(validate_provider_configs(&[provider]).is_ok());
}

#[test]
fn an_oauth_client_id_is_visible_ascii() {
    for client_id in ["", "has space", "line\nbreak"] {
        let mut provider = provider("a");
        provider.oauth = Some(ProviderOAuthConfig {
            client_id: client_id.into(),
            ..oauth()
        });
        let error = validate_provider_configs(&[provider]).unwrap_err();
        assert_eq!(error.field(), Some("providers.0.oauth.client_id"));
    }
}
