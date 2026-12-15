#![allow(dead_code, unused_imports)]
//! The `[cron]` table: defaults, ranges, and its publication surface (spec
//! 130 §3.6).

use std::collections::BTreeMap;

use rsia_core::config::publication::{PublicationSnapshot, cron_cold_paths, load_publication};
use rsia_core::config::{ConfigError, CronConfig, DeploymentConfig, load_deployment};
use tempfile::TempDir;

/// Write `text` as `config.toml` and load it through the real deployment
/// loader, so the test exercises validation, not a bare deserializer.
fn load_deployment_from(text: &str) -> Result<DeploymentConfig, ConfigError> {
    let root = TempDir::new().expect("temp root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_deployment(root.path())
}

/// Write `text` as `config.toml` and build the real publication snapshot.
fn snapshot(text: &str) -> PublicationSnapshot {
    let root = TempDir::new().expect("temp root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_publication(root.path(), &BTreeMap::new(), None).expect("the publication loads")
}

#[test]
fn cron_defaults_and_ranges_are_fixed() {
    let config: DeploymentConfig =
        serde_yaml_ng::from_str("schema: rsia.deployment.v1\ncron: {}\n").unwrap();
    assert_eq!(config.cron.unwrap(), CronConfig::default());
    assert_eq!(
        CronConfig::default(),
        CronConfig {
            enabled: true,
            max_concurrent_runs: 4,
            poll_interval_ms: 30_000,
            time_zone: None,
            shell: Default::default(),
        }
    );
    for text in [
        "[cron]\nmax_concurrent_runs = 0\n",
        "[cron]\nmax_concurrent_runs = 33\n",
        "[cron]\npoll_interval_ms = 999\n",
        "[cron]\npoll_interval_ms = 60_001\n",
        "[cron]\nenabled = \"maybe\"\n",
        "[cron]\nunknown_key = 1\n",
        "[cron.shell]\ndefault_timeout_seconds = 29\n",
        "[cron.shell]\ndefault_timeout_seconds = 3_601\n",
        "[cron.shell]\nmax_output_bytes = 0\n",
        "[cron.shell]\nmax_output_bytes = 1_048_577\n",
        "[cron.shell]\nunknown_key = 1\n",
    ] {
        assert!(load_deployment_from(text).is_err(), "{text}");
    }
}

#[test]
fn the_time_zone_key_is_optional_and_validated_at_load() {
    let config: DeploymentConfig =
        serde_yaml_ng::from_str("schema: rsia.deployment.v1\ncron: {}\n").unwrap();
    assert_eq!(config.cron.unwrap().time_zone, None);

    let loaded = load_deployment_from("[cron]\ntime_zone = \"Asia/Shanghai\"\n")
        .expect("a valid IANA name loads");
    assert_eq!(
        loaded.cron.unwrap().time_zone.as_deref(),
        Some("Asia/Shanghai")
    );

    for text in [
        "[cron]\ntime_zone = \"\"\n",
        "[cron]\ntime_zone = \"Mars/Olympus\"\n",
    ] {
        let error = load_deployment_from(text).expect_err(text);
        assert_eq!(error.field(), Some("cron.time_zone"), "{text}");
        assert!(error.to_string().contains("Asia/Shanghai"), "{text}");
    }
}

#[test]
fn the_time_zone_enters_the_digest_and_is_hot() {
    let shanghai = snapshot("[cron]\ntime_zone = \"Asia/Shanghai\"\n");
    let new_york = snapshot("[cron]\ntime_zone = \"America/New_York\"\n");
    assert_ne!(shanghai.digest().unwrap(), new_york.digest().unwrap());

    let baseline = CronConfig::default();
    let hot = CronConfig {
        time_zone: Some("Asia/Shanghai".into()),
        ..baseline.clone()
    };
    assert!(cron_cold_paths(&hot, &baseline).is_empty());
}

#[test]
fn only_poll_interval_is_cold() {
    let baseline = CronConfig::default();
    let hot = CronConfig {
        enabled: false,
        max_concurrent_runs: 8,
        ..baseline.clone()
    };
    assert!(cron_cold_paths(&hot, &baseline).is_empty());
    let cold = CronConfig {
        poll_interval_ms: 5_000,
        ..baseline.clone()
    };
    assert_eq!(cron_cold_paths(&cold, &baseline), ["cron.poll_interval_ms"]);
}

#[test]
fn the_cron_table_enters_the_publication_digest() {
    let a = snapshot("[cron]\nenabled = true\n").digest().unwrap();
    let b = snapshot("[cron]\nenabled = false\n").digest().unwrap();
    assert_ne!(a, b);
    let empty = snapshot("").digest().unwrap();
    let empty_table = snapshot("[cron]\n").digest().unwrap();
    assert_eq!(empty, empty_table, "an empty table is absent");
    let explicit =
        snapshot("[cron]\nenabled = true\nmax_concurrent_runs = 4\npoll_interval_ms = 30000\n")
            .digest()
            .unwrap();
    assert_eq!(empty, explicit);
}

#[test]
fn the_range_error_names_the_offending_field() {
    let error =
        load_deployment_from("[cron]\nmax_concurrent_runs = 0\n").expect_err("zero is rejected");
    assert_eq!(error.field(), Some("cron.max_concurrent_runs"));
    let error = load_deployment_from("[cron]\npoll_interval_ms = 60_001\n").expect_err("too slow");
    assert_eq!(error.field(), Some("cron.poll_interval_ms"));
}

#[test]
fn load_deployment_folds_the_explicit_default_into_absence() {
    let absent = load_deployment_from("").expect("an absent table loads");
    assert_eq!(absent.cron, None);
    let explicit = load_deployment_from("[cron]\n").expect("an empty table loads");
    assert_eq!(explicit.cron, None);
    let hot = load_deployment_from("[cron]\nenabled = false\n").expect("a hot value loads");
    assert_eq!(
        hot.cron,
        Some(CronConfig {
            enabled: false,
            ..CronConfig::default()
        })
    );
}

#[test]
fn cron_shell_defaults_and_ranges_are_fixed() {
    use rsia_core::config::CronShellConfig;
    let config: DeploymentConfig =
        serde_yaml_ng::from_str("schema: rsia.deployment.v1\ncron:\n  shell: {}\n").unwrap();
    assert_eq!(config.cron.unwrap().shell, CronShellConfig::default());
    assert_eq!(
        CronShellConfig::default(),
        CronShellConfig {
            default_timeout_seconds: 300,
            max_output_bytes: 65_536,
            ..CronShellConfig::default()
        }
    );
    let error = load_deployment_from("[cron.shell]\ndefault_timeout_seconds = 29\n")
        .expect_err("29 is rejected");
    assert_eq!(error.field(), Some("cron.shell.default_timeout_seconds"));
    let error =
        load_deployment_from("[cron.shell]\nmax_output_bytes = 0\n").expect_err("0 is rejected");
    assert_eq!(error.field(), Some("cron.shell.max_output_bytes"));
    assert_eq!(
        CronShellConfig::default().execution,
        rsia_core::config::CronExecutionBackend::Host
    );
}

#[test]
fn a_cron_command_list_entry_must_be_unique_and_nonempty() {
    for (document, field) in [
        (
            "[cron.shell]\nallow_commands = [\"git\", \"git\"]\n",
            "cron.shell.allow_commands",
        ),
        (
            "[cron.shell]\ndeny_commands = [\"\"]\n",
            "cron.shell.deny_commands",
        ),
    ] {
        let error = load_deployment_from(document).expect_err("the list is rejected");
        assert_eq!(error.field(), Some(field));
    }
}

#[test]
fn the_shell_keys_are_hot_paths() {
    use rsia_core::config::CronShellConfig;
    let baseline = CronConfig::default();
    let hot = CronConfig {
        shell: CronShellConfig {
            default_timeout_seconds: 600,
            max_output_bytes: 1_024,
            ..CronShellConfig::default()
        },
        ..baseline.clone()
    };
    assert!(cron_cold_paths(&hot, &baseline).is_empty());
}
