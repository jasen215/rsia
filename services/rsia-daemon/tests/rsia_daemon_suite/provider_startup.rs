//! Provider configuration at daemon startup (spec 32 rules 3, 5; AC-17).

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use support::{paths, spawn_ready, temp_root, wait_for_log};

#[test]
fn a_duplicate_provider_id_starts_and_serves_safe_defaults() {
    let temp = temp_root();
    std::fs::write(
        temp.path().join("config.toml"),
        r#"
[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m"
context_window = 1024
max_output_tokens = 64

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m"
context_window = 1024
max_output_tokens = 64
"#,
    )
    .unwrap();
    let layout = paths(&temp);
    let socket = layout.socket.clone();
    // Spec 29 rule 6: an invalid configuration no longer stops startup; the
    // daemon serves `SafeDefaults` and records a redacted error.
    let daemon = spawn_ready(temp.path(), &socket);
    let log = wait_for_log(&layout.logs.join("daemon.log"), "config startup error=");
    assert!(log.contains("error - config startup error="), "log: {log}");
    drop(daemon);
}

#[test]
fn no_providers_starts_and_logs_the_provider_test_hint() {
    let temp = temp_root();
    let layout = paths(&temp);
    let socket = layout.socket.clone();
    let daemon = spawn_ready(temp.path(), &socket);
    let log = wait_for_log(&layout.logs.join("daemon.log"), "no provider configured;");
    assert!(log.contains("warn - no provider configured;"), "log: {log}");
    drop(daemon);
}
