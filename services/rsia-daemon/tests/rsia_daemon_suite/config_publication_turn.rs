//! A turn reads the published configuration and generation from one snapshot
//! (spec 29 rule 11).
//!
//! A publication that lands while a turn is starting must not split the two
//! reads: the context's model and its `config_generation` come from the same
//! `ConfigService::resolved_for` call.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use rsia_daemon::{
    ConfigApplyRequest, ConnectionContext, Handler, NotificationQueue, RequestMeta,
    TurnContextError,
};
use rsia_protocol::{ErrorCode, TurnId};
use rsia_testkit::ScriptedTurn;
use support::method_fixture::{CONFIG, Fixture};

/// The fixture deployment with a second model and `other-model` as the
/// deployment default.
const OTHER_MODEL: &str = r#"
[model]
default_provider = "test"
default_model = "other-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192
"#;

fn content(text: &str) -> ConfigApplyRequest {
    ConfigApplyRequest {
        generation: None,
        dry_run: false,
        content: Some(text.to_owned()),
        expected_version: None,
    }
}

#[test]
fn apply_during_a_turn_leaves_the_turn_on_its_snapshot() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: Vec::new(),
        delay: None,
    }]);
    let service = fixture.turn_context_with_config();

    // Start a turn under model A.
    let first = service
        .start(fixture.session, TurnId::new())
        .expect("the first turn starts");
    let first_context = std::sync::Arc::clone(&first.build.context);
    assert_eq!(first_context.model(), "test-model");
    let first_generation = first_context.config_generation();
    drop(first);

    // A publication changing `[model].default_model` to B lands after the turn
    // froze its context.
    let outcome = fixture
        .config
        .apply(content(OTHER_MODEL))
        .expect("the publication applies");
    assert!(
        outcome.generation > first_generation,
        "the apply advanced the generation"
    );

    // The frozen context still carries model A and its own generation.
    assert_eq!(first_context.model(), "test-model");
    assert_eq!(first_context.config_generation(), first_generation);

    // The next turn reads the new publication pair.
    let second = service
        .start(fixture.session, TurnId::new())
        .expect("the second turn starts");
    assert_eq!(second.build.context.model(), "other-model");
    assert_eq!(second.build.context.config_generation(), outcome.generation);
}

/// The fixture deployment with two providers. `[model]` defaults to
/// `alpha/alpha-1`, and `agent-a` is bound to the same pair, so a default
/// switch to `beta/beta-1` must move the deployment default without moving
/// the bound Agent.
const TWO_PROVIDERS: &str = r#"
[model]
default_provider = "alpha"
default_model = "alpha-1"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
model = { provider_id = "alpha", model = "alpha-1" }

[[providers]]
provider_id = "alpha"
kind = "openai_compatible"
base_url = "https://alpha.test/v1"

[[providers.models]]
model = "alpha-1"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "alpha-2"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "beta"
kind = "openai_compatible"
base_url = "https://beta.test/v1"

[[providers.models]]
model = "beta-1"
context_window = 200000
max_output_tokens = 8192
"#;

/// `TWO_PROVIDERS` with only `[model]` moved to `beta/beta-1`.
fn beta_default() -> String {
    let moved = TWO_PROVIDERS
        .replace(
            "default_provider = \"alpha\"",
            "default_provider = \"beta\"",
        )
        .replace("default_model = \"alpha-1\"", "default_model = \"beta-1\"");
    assert_ne!(
        moved, TWO_PROVIDERS,
        "the fixture text moved; update the helper"
    );
    moved
}

/// The document with `agent-a`'s explicit model binding removed.
///
/// `select_model` prefers the Agent binding over the deployment default, so a
/// default switch is only observable on a session whose Agent has no binding.
fn without_agent_binding(document: &str) -> String {
    let removed = document.replace(
        "model = { provider_id = \"alpha\", model = \"alpha-1\" }\n",
        "",
    );
    assert_ne!(
        removed, document,
        "the fixture text moved; update the helper"
    );
    removed
}

#[test]
fn a_default_switch_applies_to_the_next_turn_only() {
    let fixture = Fixture::new(Vec::new());
    fixture
        .config
        .apply(content(&without_agent_binding(TWO_PROVIDERS)))
        .expect("the two-provider deployment applies");
    let service = fixture.turn_context_with_config();

    let first = service
        .start(fixture.session, TurnId::new())
        .expect("the first turn starts");
    let frozen = std::sync::Arc::clone(&first.build.context);
    assert_eq!(frozen.model(), "alpha-1");
    let first_generation = frozen.config_generation();
    drop(first);

    let outcome = fixture
        .config
        .apply(content(&without_agent_binding(&beta_default())))
        .expect("the default switch applies");
    assert_eq!(
        outcome.generation,
        first_generation + 1,
        "the switch advances the generation by exactly one"
    );

    // The context frozen before the switch keeps its pair and its generation.
    assert_eq!(frozen.model(), "alpha-1");
    assert_eq!(frozen.config_generation(), first_generation);

    // The next turn reads the switched default from the new publication.
    let second = service
        .start(fixture.session, TurnId::new())
        .expect("the second turn starts");
    assert_eq!(second.build.context.model(), "beta-1");
    assert_eq!(second.build.context.config_generation(), outcome.generation);
}

#[test]
fn an_agent_binding_survives_a_default_switch() {
    let fixture = Fixture::new(Vec::new());
    let first = fixture
        .config
        .apply(content(TWO_PROVIDERS))
        .expect("the two-provider deployment applies");
    let second = fixture
        .config
        .apply(content(&beta_default()))
        .expect("the default switch applies");
    assert_eq!(
        second.generation,
        first.generation + 1,
        "the switch applies rather than being rejected"
    );

    // The deployment default demonstrably moved before the binding is checked.
    let (snapshot, generation) = fixture.config.snapshot();
    let model = snapshot
        .deployment
        .model
        .as_ref()
        .expect("the deployment default exists");
    assert_eq!(model.default_provider, "beta");
    assert_eq!(model.default_model, "beta-1");
    assert_eq!(generation, second.generation);

    let service = fixture.turn_context_with_config();

    // The fixture session belongs to `agent-a`, whose binding is still
    // `alpha/alpha-1`; the deployment default is now `beta/beta-1`.
    let turn = service
        .start(fixture.session, TurnId::new())
        .expect("the turn starts under the bound agent");
    assert_eq!(turn.build.context.model(), "alpha-1");
}

/// A startup configuration failure is reported as itself: `SafeDefaults` has
/// no agents, so a plain lookup would name the agent and hide the real cause.
#[tokio::test]
async fn a_startup_config_failure_is_named_on_turn_start_and_config_models() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: Vec::new(),
        delay: None,
    }]);
    let invalid = format!(
        "{CONFIG}\n[model_aliases.ds]\nprovider_id = \"missing\"\nmodel = \"test-model\"\n"
    );
    std::fs::write(fixture.paths.root.join("config.toml"), invalid).expect("write config.toml");
    fixture
        .config
        .reconcile_startup()
        .expect("an invalid config does not stop startup");

    let service = fixture.turn_context_with_config();
    let error = service
        .start(fixture.session, TurnId::new())
        .expect_err("SafeDefaults carries no agents");
    let TurnContextError::Config(error) = error else {
        panic!("expected a config error, got {error:?}");
    };
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(
        error.message.contains("model_aliases.ds"),
        "the turn names the invalid field: {}",
        error.message
    );

    let handler = rsia_daemon::config_models::ConfigModelsHandler::new(fixture.shared(false));
    let (outbound, _inbound) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, outbound);
    let error = handler
        .handle(
            serde_json::json!({ "agent_id": fixture.agent.to_string() }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("SafeDefaults carries no agents");
    assert_eq!(error.code, ErrorCode::ConfigInvalid.number());
    assert!(
        error.message.contains("model_aliases.ds"),
        "config.models names the invalid field: {}",
        error.message
    );
}
