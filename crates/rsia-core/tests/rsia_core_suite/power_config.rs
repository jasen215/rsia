#![allow(dead_code, unused_imports)]
//! The `[power]` table: default, folding, and its cold-path surface (spec 168 §4.1).

use std::collections::BTreeMap;

use rsia_core::config::publication::{PublicationSnapshot, load_publication, power_cold_paths};
use rsia_core::config::{ConfigError, DeploymentConfig, PowerConfig, load_deployment};
use tempfile::TempDir;

fn load_deployment_from(text: &str) -> Result<DeploymentConfig, ConfigError> {
    let root = TempDir::new().expect("temp root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_deployment(root.path())
}

fn snapshot(text: &str) -> PublicationSnapshot {
    let root = TempDir::new().expect("temp root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_publication(root.path(), &BTreeMap::new(), None).expect("the publication loads")
}

#[test]
fn the_power_table_defaults_to_enabled() {
    let config = load_deployment_from("").expect("an absent table loads");
    assert_eq!(config.power, None);
    assert!(config.power_config().prevent_sleep_while_active);
}

#[test]
fn an_explicit_false_is_kept_and_a_default_table_folds_into_absence() {
    let disabled =
        load_deployment_from("[power]\nprevent_sleep_while_active = false\n").expect("loads");
    assert_eq!(
        disabled.power,
        Some(PowerConfig {
            prevent_sleep_while_active: false
        })
    );
    for text in ["[power]\n", "[power]\nprevent_sleep_while_active = true\n"] {
        assert_eq!(
            load_deployment_from(text).expect("loads").power,
            None,
            "{text}"
        );
    }
    let error =
        load_deployment_from("[power]\nunknown_key = 1\n").expect_err("an unknown key is rejected");
    assert!(error.to_string().contains("unknown"), "{error}");
}

#[test]
fn the_power_key_is_cold_and_enters_the_publication_digest() {
    let enabled = snapshot("").digest().expect("digest");
    let disabled = snapshot("[power]\nprevent_sleep_while_active = false\n")
        .digest()
        .expect("digest");
    assert_ne!(enabled, disabled);

    let baseline = PowerConfig::default();
    assert!(power_cold_paths(&baseline, &baseline).is_empty());
    let changed = PowerConfig {
        prevent_sleep_while_active: false,
    };
    assert_eq!(
        power_cold_paths(&changed, &baseline),
        ["power.prevent_sleep_while_active"]
    );
}
