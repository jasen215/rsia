#![allow(dead_code, unused_imports)]
//! Provider set construction (spec 32 rules 5-6; AC-18).

use std::sync::Arc;

use rsia_core::config::{
    Compat, DeploymentConfig, ModelSpec, ProviderConfig, RetryPolicy, Timeouts,
};
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::registry::{ProviderBuilder, ProviderRegistry};
use rsia_testkit::sse::ScriptedTransport;

fn spec() -> ModelSpec {
    ModelSpec {
        model: "m".into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn config(id: &str) -> ProviderConfig {
    ProviderConfig {
        provider_id: id.into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![spec()],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn deployment(providers: Vec<ProviderConfig>) -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: "rsia.deployment/v1".into(),
        context_budget: None,
        model: None,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers,
        agents: std::collections::BTreeMap::new(),
        model_aliases: std::collections::BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

fn builder() -> ProviderBuilder {
    ProviderBuilder {
        transport: Arc::new(ScriptedTransport::new(Vec::new())),
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    }
}

#[test]
fn an_empty_deployment_builds_an_empty_set() {
    let set = ProviderRegistry::from_deployment(&deployment(Vec::new()), &builder()).unwrap();
    assert!(set.is_empty());
}

#[test]
fn from_deployment_registers_every_provider_by_id() {
    let set =
        ProviderRegistry::from_deployment(&deployment(vec![config("a"), config("b")]), &builder())
            .unwrap();
    assert_eq!(set.len(), 2);
    assert_eq!(set.get("a").unwrap().config.provider_id, "a");
    assert_eq!(set.get("a").unwrap().provider.id().as_str(), "a");
    assert_eq!(set.get("b").unwrap().provider.id().as_str(), "b");
}

#[test]
fn one_failed_build_fails_the_whole_set() {
    let mut broken = config("broken");
    broken.kind = "anthropic".into();
    let error =
        match ProviderRegistry::from_deployment(&deployment(vec![config("a"), broken]), &builder())
        {
            Ok(_) => panic!("one bad entry must fail the whole set"),
            Err(error) => error,
        };
    assert_eq!(error, rsia_extension::ProviderError::ProviderCapability);
}
