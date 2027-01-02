#![allow(dead_code, unused_imports)]
//! Agent route configuration and the pure plan (spec 124 §3, §4).

use std::collections::BTreeMap;

use rsia_core::config::{
    AgentConfig, CapabilitySnapshot, CatalogCapabilities, DeploymentConfig, ModelCatalog,
    plan_route, validate_agents,
};
use rsia_protocol::{AgentId, RouteCapability, RouteSkip};

fn yaml(source: &str) -> AgentConfig {
    let mut agent: AgentConfig = serde_yaml_ng::from_str(source).expect("agent config parses");
    // `deserialize_agents` fills an empty name with the table name; these
    // tests build the entry directly, so do the same here.
    if agent.name.is_empty() {
        agent.name = "agent-a".to_string();
    }
    agent
}

fn deployment(source: &str) -> DeploymentConfig {
    toml::from_str(source).expect("deployment parses")
}

struct Catalog;

impl ModelCatalog for Catalog {
    fn provider_exists(&self, provider_id: &str) -> bool {
        matches!(provider_id, "a" | "b")
    }
    fn has_model(&self, provider_id: &str, model: &str) -> bool {
        matches!(
            (provider_id, model),
            ("a", "text") | ("a", "vision") | ("b", "text")
        )
    }
}

#[test]
fn route_parses_in_config_order_with_default_attempts() {
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: b, model: text }
    - { provider_id: a, model: vision, required_capabilities: [vision], min_context_window: 128000 }
"#,
    );
    let route = agent.route.expect("route");
    assert_eq!(route.max_attempts, 3);
    assert_eq!(route.candidates[0].provider_id, "b");
    assert_eq!(
        route.candidates[1].required_capabilities,
        vec![RouteCapability::Vision]
    );
    assert_eq!(route.candidates[1].min_context_window, Some(128_000));
}

#[test]
fn route_and_model_are_mutually_exclusive() {
    let agent = yaml(
        r#"
model: { provider_id: a, model: text }
route:
  candidates:
    - { provider_id: a, model: text }
"#,
    );
    let agents = BTreeMap::from([(AgentId::parse("agent-a").unwrap(), agent)]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(error.field(), Some("agents.agent-a.route"));
}

#[test]
fn zero_candidates_and_out_of_range_attempts_are_rejected() {
    for source in [
        "route:\n  candidates: []\n",
        "route:\n  max_attempts: 0\n  candidates:\n    - { provider_id: a, model: text }\n",
        "route:\n  max_attempts: 4\n  candidates:\n    - { provider_id: a, model: text }\n",
        "route:\n  candidates:\n    - { provider_id: a, model: text, min_context_window: 0 }\n",
    ] {
        let agents = BTreeMap::from([(AgentId::parse("agent-a").unwrap(), yaml(source))]);
        assert_eq!(
            validate_agents(&agents, &Catalog).unwrap_err().field(),
            Some("agents.agent-a.route")
        );
    }
}

#[test]
fn duplicate_candidate_is_rejected() {
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: a, model: text }
    - { provider_id: a, model: text }
"#,
    );
    let agents = BTreeMap::from([(AgentId::parse("agent-a").unwrap(), agent)]);
    assert_eq!(
        validate_agents(&agents, &Catalog).unwrap_err().field(),
        Some("agents.agent-a.route.candidates")
    );
}

#[test]
fn allowed_provider_ids_must_exist() {
    let agent = yaml("allowed_provider_ids: [a, missing]\n");
    let agents = BTreeMap::from([(AgentId::parse("agent-a").unwrap(), agent)]);
    assert_eq!(
        validate_agents(&agents, &Catalog).unwrap_err().field(),
        Some("agents.agent-a.allowed_provider_ids")
    );
}

#[test]
fn capability_and_window_filtering_produce_skips_without_reordering() {
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: a, model: text, required_capabilities: [vision] }
    - { provider_id: a, model: vision, required_capabilities: [vision], min_context_window: 200000 }
    - { provider_id: b, model: text }
"#,
    );
    let deployment = deployment(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.test/v1"
[[providers.models]]
model = "text"
context_window = 100000
max_output_tokens = 4096
capabilities = ["tools"]
[[providers.models]]
model = "vision"
context_window = 128000
max_output_tokens = 4096
capabilities = ["tools", "vision"]
[[providers]]
provider_id = "b"
kind = "openai_compatible"
base_url = "https://b.test/v1"
[[providers.models]]
model = "text"
context_window = 100000
max_output_tokens = 4096
"#,
    );
    let plan = plan_route(
        &agent,
        &deployment.providers,
        &CapabilitySnapshot::default(),
    )
    .expect("routed");
    assert_eq!(plan.max_attempts, 3);
    assert_eq!(plan.order()[0].provider_id, "a");
    assert_eq!(plan.entries[0].skip, Some(RouteSkip::Capability));
    assert_eq!(plan.entries[1].skip, Some(RouteSkip::Capability));
    assert_eq!(plan.entries[2].skip, None);
}

fn vision_route() -> (AgentConfig, DeploymentConfig) {
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: a, model: vision, required_capabilities: [vision] }
    - { provider_id: a, model: text }
"#,
    );
    let config = deployment(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.test/v1"
[[providers.models]]
model = "vision"
context_window = 128000
max_output_tokens = 8192
[[providers.models]]
model = "text"
context_window = 128000
max_output_tokens = 8192
"#,
    );
    (agent, config)
}

#[test]
fn a_catalog_vision_capability_unskips_the_candidate() {
    let (agent, config) = vision_route();
    let mut capabilities = CapabilitySnapshot::default();
    capabilities.insert("a", "vision", CatalogCapabilities { vision: Some(true) });
    let plan = plan_route(&agent, &config.providers, &capabilities).expect("routed");
    assert_eq!(plan.entries[0].skip, None);
}

#[test]
fn an_unknown_catalog_vision_does_not_skip_the_candidate() {
    let (agent, config) = vision_route();
    let plan =
        plan_route(&agent, &config.providers, &CapabilitySnapshot::default()).expect("routed");
    assert_eq!(plan.entries[0].skip, None);
}

#[test]
fn a_catalog_vision_denial_skips_the_candidate() {
    let (agent, config) = vision_route();
    let mut capabilities = CapabilitySnapshot::default();
    capabilities.insert(
        "a",
        "vision",
        CatalogCapabilities {
            vision: Some(false),
        },
    );
    let plan = plan_route(&agent, &config.providers, &capabilities).expect("routed");
    assert_eq!(plan.entries[0].skip, Some(RouteSkip::Capability));
}

#[test]
fn a_vision_declaration_satisfies_a_tools_requirement() {
    // Spec 32.6 §3.1 v2: the declaration list only enables, so a model
    // declared `["vision"]` keeps the on-by-default tools and satisfies a
    // tools requirement. (The negative case — a required capability the
    // model lacks — is covered by the filtering test above.)
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: a, model: vision, required_capabilities: [tools] }
"#,
    );
    let config = deployment(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.test/v1"
[[providers.models]]
model = "vision"
context_window = 128000
max_output_tokens = 8192
capabilities = ["vision"]
"#,
    );
    let plan =
        plan_route(&agent, &config.providers, &CapabilitySnapshot::default()).expect("routed");
    assert_eq!(plan.entries[0].skip, None);
}

#[test]
fn a_candidate_outside_the_agent_grant_is_skipped() {
    let agent = yaml(
        r#"
allowed_provider_ids: [a]
route:
  candidates:
    - { provider_id: b, model: text }
    - { provider_id: a, model: text }
"#,
    );
    let deployment = deployment(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.test/v1"
[[providers.models]]
model = "text"
context_window = 100000
max_output_tokens = 4096
[[providers]]
provider_id = "b"
kind = "openai_compatible"
base_url = "https://b.test/v1"
[[providers.models]]
model = "text"
context_window = 100000
max_output_tokens = 4096
"#,
    );
    let plan = plan_route(
        &agent,
        &deployment.providers,
        &CapabilitySnapshot::default(),
    )
    .expect("routed");
    assert_eq!(plan.max_attempts, 3);
    assert_eq!(plan.entries[0].skip, Some(RouteSkip::OutsideGrant));
    assert_eq!(plan.entries[1].skip, None);
}

#[test]
fn an_unset_window_is_attempted_even_below_the_minimum() {
    let agent = yaml(
        r#"
route:
  candidates:
    - { provider_id: a, model: omitted, min_context_window: 200000 }
    - { provider_id: a, model: small, min_context_window: 200000 }
"#,
    );
    let deployment = deployment(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.test/v1"

[[providers.models]]
# context_window omitted: unset
model = "omitted"
max_output_tokens = 4096

[[providers.models]]
model = "small"
context_window = 128000
max_output_tokens = 4096
"#,
    );
    let plan = plan_route(
        &agent,
        &deployment.providers,
        &CapabilitySnapshot::default(),
    )
    .expect("routed");
    assert_eq!(plan.entries[0].skip, None);
    assert_eq!(plan.entries[1].skip, Some(RouteSkip::Capability));
}
