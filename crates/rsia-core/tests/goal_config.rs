#![allow(dead_code, unused_imports)]
use rsia_core::config::{
    ContextBudgetTable, DeploymentConfig, GoalConfig, PublicationSnapshot, load_deployment,
};
use rsia_core::context::budget::ContextBudget;

fn deployment(text: &str) -> DeploymentConfig {
    toml::from_str(text).expect("the deployment parses")
}

const BASE: &str = r#"
schema = "rsia.deployment/v1"

[model]
default_provider = "p"
default_model = "m"
"#;

#[test]
fn goal_defaults_are_conservative() {
    let config = GoalConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.max_rounds, 8);
    assert_eq!(config.blocked_after_rounds, 3);
    assert_eq!(config.token_budget, None);
}

#[test]
fn a_goal_table_parses_every_documented_key() {
    let config = deployment(&format!(
        "{BASE}\n[goal]\nenabled = true\nmax_rounds = 5\nblocked_after_rounds = 2\ntoken_budget = 1000\n"
    ));
    let goal = config.goal_config();
    assert!(goal.enabled);
    assert_eq!(goal.max_rounds, 5);
    assert_eq!(goal.blocked_after_rounds, 2);
    assert_eq!(goal.token_budget, Some(1000));
}

#[test]
fn out_of_range_goal_values_name_their_field() {
    for (text, field) in [
        ("max_rounds = 0", "goal.max_rounds"),
        ("max_rounds = 101", "goal.max_rounds"),
        ("blocked_after_rounds = 0", "goal.blocked_after_rounds"),
        ("token_budget = 0", "goal.token_budget"),
    ] {
        let config = deployment(&format!("{BASE}\n[goal]\n{text}\n"));
        let error = config.goal_config().resolve().expect_err(text);
        assert!(error.to_string().contains(field), "{error}");
    }
}

#[test]
fn absent_and_explicit_default_goal_hash_alike() {
    let absent = PublicationSnapshot {
        deployment: deployment(BASE),
        overridden_paths: Vec::new(),
    };
    let explicit = PublicationSnapshot {
        deployment: deployment(&format!(
            "{BASE}\n[goal]\nenabled = false\nmax_rounds = 8\nblocked_after_rounds = 3\n"
        )),
        overridden_paths: Vec::new(),
    };
    assert_eq!(absent.digest().unwrap(), explicit.digest().unwrap());
}

#[test]
fn context_goal_round_defaults_to_2048_and_may_only_tighten() {
    assert_eq!(ContextBudget::default().goal_round, 2048);
    assert_eq!(
        ContextBudgetTable {
            goal_round: Some(1024),
            ..ContextBudgetTable::default()
        }
        .resolve_context_budget()
        .unwrap()
        .goal_round,
        1024
    );
    let too_large = ContextBudgetTable {
        goal_round: Some(4096),
        ..ContextBudgetTable::default()
    }
    .resolve_context_budget();
    assert!(too_large.is_err());
}

#[test]
fn the_loader_makes_context_goal_round_configurable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[context]\ngoal_round = 1024\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let budget = deployment.resolved_context_budget().unwrap();
    assert_eq!(budget.goal_round, 1024);
}

#[test]
fn the_loader_rejects_an_upward_context_goal_round() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[context]\ngoal_round = 4096\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let error = deployment.resolved_context_budget().unwrap_err();
    assert!(error.to_string().contains("context.goal_round"), "{error}");
}

#[test]
fn an_old_context_budget_without_goal_round_decodes_to_2048() {
    let mut value = serde_json::to_value(ContextBudget::default()).unwrap();
    value.as_object_mut().unwrap().remove("goal_round");
    let decoded: ContextBudget = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.goal_round, 2048);
}
