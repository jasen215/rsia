//! Startup decides once whether the inhibitor is assembled (spec 168 §4.1, §5.5).

#![cfg(unix)]
#![allow(dead_code)]

use crate::support;

use support::{config, paths, temp_root};

fn write_config(temp: &tempfile::TempDir, text: &str) {
    std::fs::write(temp.path().join("config.toml"), text).expect("config.toml");
}

fn daemon_log(prepared: &rsia_daemon::Prepared) -> String {
    prepared.log.flush();
    std::fs::read_to_string(prepared.paths.logs.join("daemon.log")).expect("daemon.log")
}

#[tokio::test]
async fn a_disabled_power_table_assembles_nothing_and_logs_off() {
    let temp = temp_root();
    write_config(&temp, "[power]\nprevent_sleep_while_active = false\n");
    let config = config(&temp, paths(&temp).socket);
    let prepared = rsia_daemon::prepare(&config).await.expect("prepare");

    assert!(prepared.power.is_none());
    let log = daemon_log(&prepared);
    assert!(
        log.contains("power inhibit disabled reason=config-off"),
        "{log}"
    );
}

#[tokio::test]
async fn the_env_override_disables_an_enabled_table() {
    let temp = temp_root();
    write_config(&temp, "");
    let mut config = config(&temp, paths(&temp).socket);
    config.power_env = Some("1".to_owned());
    let prepared = rsia_daemon::prepare(&config).await.expect("prepare");

    assert!(prepared.power.is_none());
    let log = daemon_log(&prepared);
    assert!(
        log.contains("power inhibit disabled reason=env-off"),
        "{log}"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn an_enabled_power_table_assembles_the_inhibitor() {
    let temp = temp_root();
    write_config(&temp, "");
    let config = config(&temp, paths(&temp).socket);
    let prepared = rsia_daemon::prepare(&config).await.expect("prepare");
    assert!(prepared.power.is_some());
}
