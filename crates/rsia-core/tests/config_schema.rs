#![allow(dead_code, unused_imports)]
//! The typed config schema and its wire spellings (spec 28 §3, AC-1/AC-21).

use rsia_core::config::{
    AgentConfig, BudgetOverride, DeploymentConfig, FEATURE_59_BUDGET_FIELDS, MaxTokensField,
    ModelBinding, PromptUpdate, ProviderConfig, ReasoningConfig, ReasoningEffort, RetryPolicy,
    WorkspaceMode,
};
use std::time::Duration;

#[test]
fn shared_backoff_matches_the_existing_retry_formula() {
    let policy = RetryPolicy {
        base_delay_ms: 500,
        max_delay_ms: 30_000,
        jitter_ratio: 0.5,
        ..RetryPolicy::default()
    };
    for (attempt, unit, expected_ms) in [
        (0, 0.0, 250),
        (0, 1.0, 750),
        (1, 0.5, 1_000),
        (20, 0.5, 30_000),
        (20, -1.0, 15_000),
        (20, 2.0, 45_000),
    ] {
        assert_eq!(
            policy.backoff_delay(attempt, unit),
            Duration::from_millis(expected_ms),
            "attempt={attempt} unit={unit}"
        );
    }
    let extreme = RetryPolicy {
        base_delay_ms: u64::MAX,
        max_delay_ms: 30_000,
        ..RetryPolicy::default()
    };
    assert_eq!(
        extreme.backoff_delay(u32::MAX, 0.5),
        Duration::from_secs(30)
    );
    assert_eq!(
        RetryPolicy {
            max_delay_ms: 0,
            ..RetryPolicy::default()
        }
        .backoff_delay(0, 0.5),
        Duration::ZERO
    );
    assert!(RetryPolicy::jitter_unit() >= 0.0);
    assert!(RetryPolicy::jitter_unit() < 1.0);
}

#[test]
fn an_agent_config_defaults_to_an_empty_name_and_follow_mode() {
    let config: AgentConfig = serde_yaml_ng::from_str("{}").expect("parse");
    assert_eq!(config.name, "");
    assert_eq!(config.workspace_mode, WorkspaceMode::Follow);
    assert_eq!(config.model, None);
    assert!(config.allowed_preset_ids.is_empty());
    assert_eq!(config.budget, None);
    assert_eq!(config.session_budget, None);
}

#[test]
fn a_full_agent_config_round_trips_yaml() {
    let yaml = r#"
name: Scout
workspace_mode: fixed
default_workspace_id: ws-1
default_preset_id: 01JCE7Y8Z6QK4M2N8V3T5B9X20
allowed_preset_ids: [01JCE7Y8Z6QK4M2N8V3T5B9X20]
model: { provider_id: openai, model: gpt-x }
max_tool_rounds: 12
budget: { tokens_out: 10 }
session_budget: { tokens_in: 20 }
"#;
    let config: AgentConfig = serde_yaml_ng::from_str(yaml).expect("parse");
    assert_eq!(config.name, "Scout");
    assert_eq!(
        config.model,
        Some(ModelBinding {
            provider_id: "openai".into(),
            model: "gpt-x".into(),
        })
    );
    assert_eq!(config.max_tool_rounds, Some(12));
    assert_eq!(config.budget.unwrap().tokens_out, Some(10));
    assert_eq!(config.session_budget.unwrap().tokens_in, Some(20));
}

#[test]
fn an_agent_config_rejects_a_legacy_key() {
    let error =
        serde_yaml_ng::from_str::<AgentConfig>("name: Scout\nrole: reviewer\n").unwrap_err();
    assert!(error.to_string().contains("role"));
}

#[test]
fn prompt_update_uses_snake_case_on_the_wire() {
    assert_eq!(
        serde_yaml_ng::to_string(&PromptUpdate::InPlace)
            .unwrap()
            .trim(),
        "in_place"
    );
    assert_eq!(
        serde_yaml_ng::to_string(&PromptUpdate::InHistory)
            .unwrap()
            .trim(),
        "in_history"
    );
}

#[test]
fn budget_override_has_the_feature_59_field_set() {
    let value = serde_yaml_ng::to_value(BudgetOverride::default()).unwrap();
    let keys: Vec<_> = value
        .as_mapping()
        .unwrap()
        .keys()
        .map(|key| key.as_str().unwrap())
        .collect();
    assert_eq!(keys, FEATURE_59_BUDGET_FIELDS);
}

#[test]
fn provider_config_round_trips_the_spec_28_toml_shape() {
    let text = r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "openrouter"
kind = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
secret_ref = "keychain:openrouter"
compat = { max_tokens_field = "max_completion_tokens", reasoning_format = "openrouter" }
timeouts = { total_ms = 600000 }
retry = { max_retries = 3 }

[[providers.models]]
model = "deepseek/deepseek-chat"
label = "DeepSeek Chat"
context_window = 131072
max_output_tokens = 8192
capabilities = ["tools"]
reasoning = { effort = "low" }
"#;
    let value: toml::Value = toml::from_str(text).expect("toml");
    let config: DeploymentConfig =
        serde_yaml_ng::from_value(serde_yaml_ng::to_value(value).expect("toml to yaml"))
            .expect("provider config parses");
    let provider = &config.providers[0];
    assert_eq!(provider.provider_id, "openrouter");
    assert_eq!(provider.kind, "openai_compatible");
    assert_eq!(
        provider.compat.max_tokens_field,
        MaxTokensField::MaxCompletionTokens
    );
    assert_eq!(provider.timeouts.total_ms, 600_000);
    assert_eq!(provider.timeouts.connect_ms, 10_000);
    assert_eq!(provider.retry.jitter_ratio, 0.5);
    assert_eq!(
        provider.models[0].reasoning.as_ref().unwrap().effort,
        ReasoningEffort::Low
    );
}

#[test]
fn providers_default_to_empty_and_reject_unknown_keys() {
    let config: DeploymentConfig =
        serde_yaml_ng::from_str("schema: rsia.deployment/v1").expect("parse");
    assert!(config.providers.is_empty());
    let error = serde_yaml_ng::from_str::<ProviderConfig>(
        "provider_id: p\nkind: openai_compatible\nbase_url: http://x\nbogus: 1",
    )
    .unwrap_err();
    assert!(error.to_string().contains("bogus"));
}

#[test]
fn native_compaction_defaults_to_none_and_accepts_false() {
    let provider = |extra: &str| {
        format!(
            "provider_id: p\nkind: openai_compatible\nbase_url: http://x\nmodels:\n  - model: m\n    context_window: 4096\n    max_output_tokens: 512\n{extra}"
        )
    };
    let base = provider("");
    let parsed: ProviderConfig = serde_yaml_ng::from_str(&base).expect("absent parses");
    assert_eq!(parsed.native_compaction, None);

    let parsed: ProviderConfig =
        serde_yaml_ng::from_str(&provider("native_compaction: false\n")).expect("false parses");
    assert_eq!(parsed.native_compaction, Some(false));

    let parsed: ProviderConfig = serde_yaml_ng::from_str(&provider("native_compaction: true\n"))
        .expect("true parses; semantic validation rejects it");
    assert_eq!(parsed.native_compaction, Some(true));
}

#[test]
fn native_compaction_is_omitted_when_none() {
    let provider: ProviderConfig = serde_yaml_ng::from_str(
        "provider_id: p\nkind: openai_compatible\nbase_url: http://x\nmodels:\n  - model: m\n    context_window: 4096\n    max_output_tokens: 512",
    )
    .expect("parses");
    let yaml = serde_yaml_ng::to_string(&provider).expect("serializes");
    assert!(!yaml.contains("native_compaction"), "{yaml}");
}

#[test]
fn session_budget_parses_independently_of_the_turn_budget() {
    let yaml = r#"
name: Scout
budget: { tokens_in: 200000 }
session_budget: { tokens_in: 2000000, tokens_out: 200000, tool_calls: 500 }
"#;
    let config: AgentConfig = serde_yaml_ng::from_str(yaml).expect("parse");
    assert_eq!(config.budget.unwrap().tokens_in, Some(200_000));
    let session = config.session_budget.expect("session budget");
    assert_eq!(session.tokens_in, Some(2_000_000));
    assert_eq!(session.tokens_out, Some(200_000));
    assert_eq!(session.tool_calls, Some(500));
    assert_eq!(session.wall_time_ms, None);
}

#[test]
fn session_budget_defaults_to_none_and_rejects_unknown_fields() {
    let config: AgentConfig = serde_yaml_ng::from_str("name: Scout").expect("parse");
    assert_eq!(config.session_budget, None);

    let error = serde_yaml_ng::from_str::<AgentConfig>("session_budget: { bogus: 1 }").unwrap_err();
    assert!(error.to_string().contains("bogus"));
}

fn deployment_with_reasoning(line: &str) -> String {
    format!(
        r#"
[model]
default_provider = "p"
default_model = "m"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m"
context_window = 4096
max_output_tokens = 512
{line}
"#
    )
}

#[test]
fn reasoning_effort_spells_every_variant_once() {
    assert_eq!(ReasoningEffort::Off.as_str(), "off");
    assert_eq!(ReasoningEffort::Low.as_str(), "low");
    assert_eq!(ReasoningEffort::Medium.as_str(), "medium");
    assert_eq!(ReasoningEffort::High.as_str(), "high");
    for effort in [
        ReasoningEffort::Off,
        ReasoningEffort::Low,
        ReasoningEffort::Medium,
        ReasoningEffort::High,
    ] {
        assert_eq!(
            serde_json::to_value(effort).unwrap(),
            serde_json::json!(effort.as_str())
        );
        assert_eq!(
            serde_json::from_value::<ReasoningEffort>(serde_json::json!(effort.as_str())).unwrap(),
            effort
        );
    }
}

#[test]
fn reasoning_off_parses_and_an_empty_table_stays_low() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        deployment_with_reasoning(r#"reasoning = { effort = "off" }"#),
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    assert_eq!(
        deployment.providers[0].models[0]
            .reasoning
            .as_ref()
            .expect("reasoning is configured")
            .effort,
        ReasoningEffort::Off
    );

    std::fs::write(
        dir.path().join("config.toml"),
        deployment_with_reasoning("reasoning = {}"),
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    assert_eq!(
        deployment.providers[0].models[0]
            .reasoning
            .as_ref()
            .expect("an empty reasoning table is configured")
            .effort,
        ReasoningEffort::Low
    );
}

#[test]
fn reasoning_effort_rejects_uppercase_aliases_and_whitespace() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["none", "Off", "OFF", "max", " off", "off "] {
        std::fs::write(
            dir.path().join("config.toml"),
            deployment_with_reasoning(&format!(r#"reasoning = {{ effort = "{bad}" }}"#)),
        )
        .unwrap();
        let error = rsia_core::config::load_deployment(dir.path()).unwrap_err();
        assert_eq!(
            error.code,
            rsia_protocol::ErrorCode::ConfigInvalid,
            "{bad:?}"
        );
        assert_eq!(error.field(), Some("config.toml"), "{bad:?}");
    }
}

#[test]
fn an_absent_permissions_table_resolves_to_auto_and_ask() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    let defaults = deployment.permissions.map_or_else(
        rsia_core::permissions::PermissionDefaults::default,
        |table| table.resolve().expect("the default table resolves"),
    );
    assert_eq!(
        defaults.workspace_write,
        rsia_core::permissions::WorkspaceWriteDefault::Auto
    );
    assert_eq!(
        defaults.external,
        rsia_core::permissions::ExternalDefault::Ask
    );
}

#[test]
fn the_permissions_table_resolves_every_allowed_value() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[permissions]\nworkspace_write = \"ask\"\nexternal = \"deny\"\n",
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    let defaults = deployment
        .permissions
        .expect("the table is present")
        .resolve()
        .expect("both values are allowed");
    assert_eq!(
        defaults.workspace_write,
        rsia_core::permissions::WorkspaceWriteDefault::Ask
    );
    assert_eq!(
        defaults.external,
        rsia_core::permissions::ExternalDefault::Deny
    );
}

#[test]
fn a_permissions_value_outside_its_closed_set_is_config_invalid() {
    let dir = tempfile::tempdir().unwrap();
    for (line, field) in [
        ("workspace_write = \"deny\"", "permissions.workspace_write"),
        ("external = \"auto\"", "permissions.external"),
        ("external = \"always\"", "permissions.external"),
    ] {
        std::fs::write(
            dir.path().join("config.toml"),
            format!("[permissions]\n{line}\n"),
        )
        .unwrap();
        let error = rsia_core::config::load_deployment(dir.path()).unwrap_err();
        assert_eq!(
            error.code,
            rsia_protocol::ErrorCode::ConfigInvalid,
            "{line}"
        );
        assert_eq!(error.field(), Some(field), "{line}");
    }
}

#[test]
fn the_policy_baseline_reconfirm_switch_defaults_on() {
    let dir = tempfile::tempdir().unwrap();
    for text in [
        "",
        "[permissions]\n",
        "[permissions]\nworkspace_write = \"ask\"\n",
        "[permissions]\npolicy_baseline_reconfirm = true\n",
    ] {
        std::fs::write(dir.path().join("config.toml"), text).unwrap();
        let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
        assert!(
            deployment
                .permissions
                .unwrap_or_default()
                .policy_baseline_reconfirm,
            "{text:?}"
        );
    }
    std::fs::write(
        dir.path().join("config.toml"),
        "[permissions]\npolicy_baseline_reconfirm = false\n",
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    assert!(
        !deployment
            .permissions
            .expect("the table is present")
            .policy_baseline_reconfirm
    );
    std::fs::write(
        dir.path().join("config.toml"),
        "[permissions]\npolicy_baseline_reconfirm = \"yes\"\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::ConfigInvalid);
    std::fs::write(
        dir.path().join("config.toml"),
        "[permissions]\nunknown_key = 1\n",
    )
    .unwrap();
    let error = rsia_core::config::load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::ConfigInvalid);
}

#[test]
fn supported_levels_parse_and_default_to_none() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        deployment_with_reasoning(r#"reasoning = { effort = "low", supported = ["off", "high"] }"#),
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    let reasoning = deployment.providers[0].models[0]
        .reasoning
        .as_ref()
        .expect("reasoning is configured");
    assert_eq!(
        reasoning.supported,
        Some(vec![ReasoningEffort::Off, ReasoningEffort::High])
    );
    assert!(reasoning.supports(ReasoningEffort::High));
    assert!(!reasoning.supports(ReasoningEffort::Medium));
    assert_eq!(
        reasoning.effective_levels(),
        vec![ReasoningEffort::Off, ReasoningEffort::High]
    );
}

#[test]
fn an_absent_supported_list_allows_every_level() {
    let config = ReasoningConfig {
        effort: ReasoningEffort::Low,
        supported: None,
    };
    assert!(config.supports(ReasoningEffort::Off));
    assert!(config.supports(ReasoningEffort::High));
    assert_eq!(config.effective_levels().len(), 4);
}

#[test]
fn a_model_without_reasoning_has_no_default_level() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        deployment_with_reasoning(""),
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    assert!(deployment.providers[0].models[0].reasoning.is_none());
    assert_eq!(ReasoningEffort::parse("off"), Some(ReasoningEffort::Off));
    assert_eq!(ReasoningEffort::parse("bogus"), None);
}

#[test]
fn a_retry_policy_defaults_stream_replays_to_one_and_accepts_zero() {
    let parse = |extra: &str| -> ProviderConfig {
        serde_yaml_ng::from_str(&format!(
            "provider_id: p\nkind: openai_compatible\nbase_url: http://x\nmodels:\n  - model: m\n    context_window: 4096\n    max_output_tokens: 512\n{extra}"
        ))
        .expect("provider config parses")
    };
    assert_eq!(parse("").retry.stream_replays, 1);
    assert_eq!(
        parse("retry: { stream_replays: 0 }\n").retry.stream_replays,
        0
    );
}

#[test]
fn model_limits_may_be_omitted_and_are_skipped_when_zero() {
    let text = r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m"
"#;
    let config: DeploymentConfig = toml::from_str(text).expect("omitted limits parse");
    let spec = &config.providers[0].models[0];
    assert_eq!(spec.context_window, 0);
    assert_eq!(spec.max_output_tokens, 0);

    let yaml = serde_yaml_ng::to_string(spec).expect("serialize");
    assert!(!yaml.contains("context_window"), "{yaml}");
    assert!(!yaml.contains("max_output_tokens"), "{yaml}");
}
