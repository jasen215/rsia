#![allow(dead_code, unused_imports)]
//! Deployment model aliases (spec 148 §3.1-§3.5).

use std::collections::BTreeMap;

use rsia_core::config::{
    DeploymentConfig, ModelBinding, ModelCatalog, ModelReferenceError, expand_model_aliases,
    load_publication, resolve_model_reference,
};

const BASE: &str = r#"
[[providers]]
provider_id = "openai"
kind = "openai_compatible"
base_url = "https://openai.test/v1"

[[providers.models]]
model = "gpt-5.4-mini"
context_window = 200000
max_output_tokens = 8192
"#;

fn publication(text: &str) -> rsia_core::config::PublicationSnapshot {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(dir.path().join("config.toml"), text).expect("config.toml");
    load_publication(dir.path(), &BTreeMap::new(), None).expect("publication")
}

#[test]
fn a_model_alias_table_projects_into_the_snapshot() {
    let snapshot = publication(&format!(
        "{BASE}\n[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gpt-5.4-mini\"\n"
    ));
    assert_eq!(
        snapshot.deployment.model_aliases["fast"],
        ModelBinding {
            provider_id: "openai".into(),
            model: "gpt-5.4-mini".into(),
        }
    );
}

#[test]
fn an_unknown_key_inside_an_alias_names_the_alias() {
    let dir = tempfile::tempdir().expect("temp root");
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "{BASE}\n[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gpt-5.4-mini\"\napi_key = \"x\"\n"
        ),
    )
    .expect("config.toml");
    let error = load_publication(dir.path(), &BTreeMap::new(), None).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model_aliases.fast"));
    assert!(error.message.contains("api_key"), "{}", error.message);
}

#[test]
fn a_missing_alias_key_names_the_alias() {
    for (body, missing) in [
        ("model = \"gpt-5.4-mini\"\n", "provider_id"),
        ("provider_id = \"openai\"\n", "model"),
    ] {
        let text = format!("{BASE}\n[model_aliases.fast]\n{body}");
        let error = toml::from_str::<DeploymentConfig>(&text).expect_err("missing key");
        let message = error.to_string();
        assert!(message.contains(missing), "{message}");
        assert!(message.contains("model_aliases.fast"), "{message}");
    }
}

#[test]
fn an_unknown_top_level_table_is_rejected() {
    // `DeploymentConfig` denies unknown fields; an old daemon without a
    // `model_aliases` field therefore rejects a config that carries the table
    // (spec AC-13). Bypass the TOML table registry to test the serde rule.
    let error =
        toml::from_str::<DeploymentConfig>("schema = \"rsia.deployment/v1\"\n[bogus]\nx = 1\n")
            .expect_err("deny_unknown_fields rejects the table");
    assert!(error.to_string().contains("unknown field"), "{error}");
}

struct Catalog;

impl ModelCatalog for Catalog {
    fn provider_exists(&self, provider_id: &str) -> bool {
        matches!(provider_id, "openai" | "anthropic" | "other")
    }

    fn has_model(&self, provider_id: &str, model: &str) -> bool {
        matches!(
            (provider_id, model),
            ("openai", "gpt-x")
                | ("openai", "small")
                | ("anthropic", "claude")
                | ("other", "quick")
        )
    }
}

fn aliases() -> BTreeMap<String, ModelBinding> {
    BTreeMap::from([
        (
            "fast".to_string(),
            ModelBinding {
                provider_id: "openai".into(),
                model: "gpt-x".into(),
            },
        ),
        (
            "quick".to_string(),
            ModelBinding {
                provider_id: "openai".into(),
                model: "small".into(),
            },
        ),
        (
            "ghost".to_string(),
            ModelBinding {
                provider_id: "openai".into(),
                model: "gone".into(),
            },
        ),
        (
            "loop".to_string(),
            ModelBinding {
                provider_id: "openai".into(),
                model: "fast".into(),
            },
        ),
    ])
}

#[test]
fn a_literal_model_id_wins_over_a_same_named_alias() {
    let resolved =
        resolve_model_reference("other", "quick", &aliases(), &Catalog).expect("literal");
    assert_eq!(resolved.provider_id, "other");
    assert_eq!(resolved.model, "quick");
}

#[test]
fn an_alias_resolves_in_its_own_provider() {
    let resolved = resolve_model_reference("openai", "fast", &aliases(), &Catalog).expect("alias");
    assert_eq!(resolved.provider_id, "openai");
    assert_eq!(resolved.model, "gpt-x");
}

#[test]
fn an_alias_under_another_provider_is_a_mismatch() {
    assert_eq!(
        resolve_model_reference("anthropic", "fast", &aliases(), &Catalog).unwrap_err(),
        ModelReferenceError::AliasProviderMismatch {
            alias: "fast".into(),
            expected_provider_id: "anthropic".into(),
            alias_provider_id: "openai".into(),
        }
    );
}

#[test]
fn an_alias_target_outside_the_catalog_is_unknown() {
    assert_eq!(
        resolve_model_reference("openai", "ghost", &aliases(), &Catalog).unwrap_err(),
        ModelReferenceError::UnknownModel {
            provider_id: "openai".into(),
            model: "gone".into(),
        }
    );
}

#[test]
fn an_unknown_token_is_unknown() {
    assert_eq!(
        resolve_model_reference("openai", "nope", &aliases(), &Catalog).unwrap_err(),
        ModelReferenceError::UnknownModel {
            provider_id: "openai".into(),
            model: "nope".into(),
        }
    );
}

#[test]
fn an_alias_target_that_names_another_alias_is_not_followed() {
    assert_eq!(
        resolve_model_reference("openai", "loop", &aliases(), &Catalog).unwrap_err(),
        ModelReferenceError::UnknownModel {
            provider_id: "openai".into(),
            model: "fast".into(),
        }
    );
}

const TWO_PROVIDERS: &str = r#"
[[providers]]
provider_id = "openai"
kind = "openai_compatible"
base_url = "https://openai.test/v1"

[[providers.models]]
model = "gpt-x"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "small"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "anthropic"
kind = "openai_compatible"
base_url = "https://anthropic.test/v1"

[[providers.models]]
model = "claude"
context_window = 200000
max_output_tokens = 8192
"#;

fn deployment(extra: &str) -> DeploymentConfig {
    // `schema` is a required field of `DeploymentConfig`; the layered loader
    // injects it, so the direct TOML fixture must supply it too.
    toml::from_str(&format!(
        "schema = \"rsia.deployment/v1\"\n{TWO_PROVIDERS}\n{extra}"
    ))
    .expect("deployment")
}

fn fixture() -> DeploymentConfig {
    deployment(
        r#"
[model]
default_provider = "openai"
default_model = "fast"

[model_aliases.fast]
provider_id = "openai"
model = "gpt-x"

[agents.scout]
name = "Scout"

[agents.scout.model]
provider_id = "openai"
model = "fast"

[agents.router]
name = "Router"

[[agents.router.route.candidates]]
provider_id = "openai"
model = "fast"

[[agents.router.route.candidates]]
provider_id = "anthropic"
model = "claude"
"#,
    )
}

#[test]
fn all_three_reference_positions_expand_to_concrete_pairs() {
    let mut deployment = fixture();
    expand_model_aliases(&mut deployment).expect("expands");

    let default = deployment.model.as_ref().expect("[model]");
    assert_eq!(default.default_model, "gpt-x");
    let scout = &deployment.agents[&rsia_protocol::AgentId::parse("scout").unwrap()];
    assert_eq!(scout.model.as_ref().unwrap().model, "gpt-x");
    let router = &deployment.agents[&rsia_protocol::AgentId::parse("router").unwrap()];
    assert_eq!(router.route.as_ref().unwrap().candidates[0].model, "gpt-x");
    assert_eq!(deployment.model_aliases["fast"].model, "gpt-x");
}

#[test]
fn expanding_twice_changes_nothing() {
    let mut once = fixture();
    expand_model_aliases(&mut once).expect("expands");
    let mut twice = once.clone();
    expand_model_aliases(&mut twice).expect("still expands");
    assert_eq!(once, twice);
}

#[test]
fn alias_names_must_match_the_slug_grammar() {
    let long = "a".repeat(33);
    for name in ["Fast", "9fast", "", "fast!", "läuft", long.as_str()] {
        // {:?} quotes the key, so an invalid slug is still valid TOML.
        let mut deployment = deployment(&format!(
            "[model_aliases.{name:?}]\nprovider_id = \"openai\"\nmodel = \"gpt-x\"\n"
        ));
        let error = expand_model_aliases(&mut deployment).unwrap_err();
        assert_eq!(
            error.field.as_deref(),
            Some("model_aliases"),
            "name {name:?}"
        );
    }
}

#[test]
fn an_alias_with_an_empty_half_is_rejected() {
    for source in [
        "[model_aliases.fast]\nprovider_id = \"\"\nmodel = \"gpt-x\"\n",
        "[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"\"\n",
    ] {
        let mut deployment = deployment(source);
        let error = expand_model_aliases(&mut deployment).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("model_aliases.fast"));
    }
}

#[test]
fn an_unknown_provider_names_the_alias_half() {
    let mut deployment =
        deployment("[model_aliases.fast]\nprovider_id = \"missing\"\nmodel = \"gpt-x\"\n");
    let error = expand_model_aliases(&mut deployment).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("model_aliases.fast.provider_id")
    );
}

#[test]
fn an_unlisted_target_model_names_the_alias_half() {
    let mut deployment =
        deployment("[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gone\"\n");
    let error = expand_model_aliases(&mut deployment).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model_aliases.fast.model"));
}

#[test]
fn an_alias_name_that_is_a_model_id_is_rejected() {
    let mut deployment =
        deployment("[model_aliases.small]\nprovider_id = \"openai\"\nmodel = \"gpt-x\"\n");
    let error = expand_model_aliases(&mut deployment).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model_aliases.small"));
}

#[test]
fn a_reference_under_another_provider_is_rejected_with_its_own_field() {
    let mut default = deployment(
        r#"
[model]
default_provider = "anthropic"
default_model = "fast"

[model_aliases.fast]
provider_id = "openai"
model = "gpt-x"
"#,
    );
    let error = expand_model_aliases(&mut default).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model.default_model"));
    assert!(error.message.contains("openai"), "{}", error.message);
    assert!(error.message.contains("anthropic"), "{}", error.message);

    let mut agent = deployment(
        r#"
[model_aliases.fast]
provider_id = "openai"
model = "gpt-x"

[agents.scout]
[agents.scout.model]
provider_id = "anthropic"
model = "fast"
"#,
    );
    let error = expand_model_aliases(&mut agent).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.model.model"));

    let mut route = deployment(
        r#"
[model_aliases.fast]
provider_id = "openai"
model = "gpt-x"

[agents.scout]
[[agents.scout.route.candidates]]
provider_id = "anthropic"
model = "fast"
"#,
    );
    let error = expand_model_aliases(&mut route).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("agents.scout.route.candidates.0.model")
    );
}

#[test]
fn duplicate_provider_ids_are_rejected_before_lookup() {
    let mut deployment =
        deployment("[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gpt-x\"\n");
    deployment.providers.push(deployment.providers[0].clone());
    let error = expand_model_aliases(&mut deployment).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("providers"));
}

#[test]
fn publication_expands_but_keeps_the_authored_file_bytes() {
    let dir = tempfile::tempdir().expect("temp root");
    let text = format!(
        "{BASE}\n[model]\ndefault_provider = \"openai\"\ndefault_model = \"fast\"\n\n\
         [model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gpt-5.4-mini\"\n"
    );
    std::fs::write(dir.path().join("config.toml"), &text).expect("config.toml");
    let snapshot = load_publication(dir.path(), &BTreeMap::new(), None).expect("publication");
    assert_eq!(
        snapshot.deployment.model.as_ref().unwrap().default_model,
        "gpt-5.4-mini"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        text,
        "the file keeps the alias"
    );
}
