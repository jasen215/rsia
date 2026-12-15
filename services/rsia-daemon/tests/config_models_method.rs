#![allow(dead_code, unused_imports)]
//! `config.models` catalogue rules (spec 60.1 §3.6).

use rsia_core::config::{AgentConfig, DeploymentConfig, PublicationSnapshot};
use rsia_core::domain::WorkspaceMode;
use rsia_daemon::config_models::catalog;
use rsia_protocol::{AgentId, ErrorCode};
use serde_json::json;

const DEPLOYMENT: &str = r#"
schema = "rsia.deployment/v1"

[model]
default_provider = "p"
default_model = "m1"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m1"
label = "Main"
context_window = 200000
max_output_tokens = 8192

[providers.models.reasoning]
effort = "high"

[[providers.models]]
model = "m2"
context_window = 128000
max_output_tokens = 4096

[providers.models.reasoning]
effort = "off"

[[providers]]
provider_id = "q"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "n1"
context_window = 64000
max_output_tokens = 2048
"#;

fn agent(model: Option<serde_json::Value>) -> AgentConfig {
    AgentConfig {
        name: "Test".to_owned(),
        workspace_mode: WorkspaceMode::Follow,
        default_workspace_id: None,
        default_workspace: None,
        default_preset_id: None,
        allowed_preset_ids: Vec::new(),
        model: model.map(|model| serde_json::from_value(model).unwrap()),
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

fn snapshot(agent: AgentConfig, overridden: &[&str]) -> PublicationSnapshot {
    let mut deployment: DeploymentConfig = toml::from_str(DEPLOYMENT).unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent);
    PublicationSnapshot {
        deployment,
        overridden_paths: overridden.iter().map(|path| (*path).to_string()).collect(),
    }
}

#[test]
fn choices_keep_config_order_and_the_deployment_default_is_current() {
    let catalog = catalog(
        &snapshot(agent(None), &[]),
        AgentId::parse("agent-a").unwrap(),
    )
    .unwrap();
    assert_eq!(
        catalog
            .choices
            .iter()
            .map(|choice| (choice.provider_id.as_str(), choice.model.as_str()))
            .collect::<Vec<_>>(),
        [("p", "m1"), ("p", "m2"), ("q", "n1")]
    );
    assert_eq!(
        catalog.source,
        rsia_protocol::ModelSourceView::DeploymentDefault
    );
    assert_eq!(catalog.current.as_ref().unwrap().model, "m1");
    assert_eq!(
        catalog.current.as_ref().unwrap().effort.as_deref(),
        Some("high")
    );
}

#[test]
fn a_pinned_agent_is_current_and_marks_agent_pinned() {
    let pinned = json!({"provider_id": "q", "model": "n1"});
    let catalog = catalog(
        &snapshot(agent(Some(pinned)), &[]),
        AgentId::parse("agent-a").unwrap(),
    )
    .unwrap();
    assert_eq!(catalog.source, rsia_protocol::ModelSourceView::AgentPinned);
    assert_eq!(catalog.current.as_ref().unwrap().provider_id, "q");
    assert_eq!(catalog.current.as_ref().unwrap().model, "n1");
}

#[test]
fn env_overrides_are_detected_from_the_published_paths() {
    for path in ["model.default_provider", "model.default_model"] {
        let catalog = catalog(
            &snapshot(agent(None), &[path]),
            AgentId::parse("agent-a").unwrap(),
        )
        .unwrap();
        assert_eq!(
            catalog.source,
            rsia_protocol::ModelSourceView::EnvOverride,
            "{path}"
        );
    }
}

#[test]
fn an_unknown_agent_is_not_found() {
    let error = catalog(
        &snapshot(agent(None), &[]),
        AgentId::parse("agent-missing").unwrap(),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[test]
fn a_missing_current_pair_is_config_invalid() {
    let mut deployment: DeploymentConfig =
        toml::from_str(&DEPLOYMENT.replace("default_model = \"m1\"", "default_model = \"absent\""))
            .unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    let snapshot = PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    };
    let error = catalog(&snapshot, AgentId::parse("agent-a").unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn a_duplicate_pair_is_config_invalid() {
    let mut deployment: DeploymentConfig = toml::from_str(DEPLOYMENT).unwrap();
    let mut duplicate = deployment.providers[0].models[0].clone();
    duplicate.model = "m2".to_string();
    deployment.providers[0].models.push(duplicate);
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    let snapshot = PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    };
    let error = catalog(&snapshot, AgentId::parse("agent-a").unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_empty_catalogue_has_no_current() {
    let mut deployment: DeploymentConfig = toml::from_str("schema = \"rsia.deployment/v1\"\n[model]\ndefault_provider = \"p\"\ndefault_model = \"m\"\n").unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    let snapshot = PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    };
    let catalog = catalog(&snapshot, AgentId::parse("agent-a").unwrap()).unwrap();
    assert!(catalog.choices.is_empty());
    assert!(catalog.current.is_none());
}

#[test]
fn a_catalogue_row_shows_off_as_a_regular_level() {
    let catalog = catalog(
        &snapshot(agent(None), &[]),
        AgentId::parse("agent-a").unwrap(),
    )
    .unwrap();
    let m2 = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "m2")
        .expect("m2 is configured");
    assert_eq!(m2.effort.as_deref(), Some("off"));
}

#[test]
fn declared_capabilities_cross_the_wire_and_undeclared_stay_empty() {
    // Spec 70.2 AC-5: the deployment's declaration is the only fact the
    // catalogue carries; an undeclared model lists no capabilities.
    let deployment = DEPLOYMENT.replace(
        "[[providers.models]]\nmodel = \"m1\"",
        "[[providers.models]]\nmodel = \"m1\"\ncapabilities = [\"tools\", \"vision\"]",
    );
    let mut deployment: DeploymentConfig = toml::from_str(&deployment).unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    let snapshot = PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    };
    let catalog = catalog(&snapshot, AgentId::parse("agent-a").unwrap()).unwrap();
    let m1 = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "m1")
        .unwrap();
    assert_eq!(m1.capabilities, ["tools", "vision"]);
    let m2 = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "m2")
        .unwrap();
    assert_eq!(m2.capabilities, [] as [&str; 0]);
}

const PROFILE_DEPLOYMENT: &str = r#"
schema = "rsia.deployment/v1"

[model]
default_provider = "p"
default_model = "gpt-5-5"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "gpt-5-5"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "acme-1"
context_window = 100000
max_output_tokens = 4096

[[providers.models]]
model = "gpt-5-5-explicit"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "off" }
"#;

fn profile_snapshot() -> PublicationSnapshot {
    let mut deployment: DeploymentConfig = toml::from_str(PROFILE_DEPLOYMENT).unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    }
}

#[test]
fn a_profile_model_without_config_reports_the_product_default() {
    let catalog = catalog(&profile_snapshot(), AgentId::parse("agent-a").unwrap()).unwrap();
    let hit = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "gpt-5-5")
        .unwrap();
    assert_eq!(hit.effort.as_deref(), Some("medium"));
    assert_eq!(hit.supported, ["off", "low", "medium", "high"]);
}

#[test]
fn an_unknown_model_without_config_keeps_effort_absent() {
    let catalog = catalog(&profile_snapshot(), AgentId::parse("agent-a").unwrap()).unwrap();
    let miss = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "acme-1")
        .unwrap();
    assert_eq!(miss.effort, None);
    assert_eq!(miss.supported, ["off", "low", "medium", "high"]);
}

#[test]
fn configured_effort_beats_the_profile() {
    let catalog = catalog(&profile_snapshot(), AgentId::parse("agent-a").unwrap()).unwrap();
    let configured = catalog
        .choices
        .iter()
        .find(|choice| choice.model == "gpt-5-5-explicit")
        .unwrap();
    assert_eq!(configured.effort.as_deref(), Some("off"));
}

const DEPLOYMENT_OMITTED_LIMITS: &str = r#"
schema = "rsia.deployment/v1"

[model]
default_provider = "p"
default_model = "m1"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m1"
"#;

#[test]
fn an_omitted_limit_pair_displays_the_static_default() {
    let mut deployment: DeploymentConfig = toml::from_str(DEPLOYMENT_OMITTED_LIMITS).unwrap();
    deployment
        .agents
        .insert(AgentId::parse("agent-a").unwrap(), agent(None));
    let snapshot = PublicationSnapshot {
        deployment,
        overridden_paths: Vec::new(),
    };
    let catalog = catalog(&snapshot, AgentId::parse("agent-a").unwrap()).unwrap();
    let current = catalog.current.expect("the default pair is current");
    assert_eq!(current.context_window, 128_000);
    assert_eq!(current.max_output_tokens, 32_768);
}
