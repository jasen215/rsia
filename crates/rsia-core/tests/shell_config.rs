#![allow(dead_code, unused_imports)]
//! The `[shell]` table: process session defaults, bounds, and refusal
//! (spec 52.1 §3, D2).

use rsia_core::config::{
    ConfigError, DEFAULT_SESSION_BUFFER_BYTES, DEFAULT_SESSION_MAX_ACTIVE, DeploymentConfig,
    SESSION_BUFFER_MAX_BYTES, SESSION_BUFFER_MIN_BYTES, SESSION_MAX_ACTIVE_MAX,
    SESSION_MAX_ACTIVE_MIN, load_deployment,
};
use rsia_protocol::ErrorCode;
use tempfile::TempDir;

fn load(text: &str) -> Result<DeploymentConfig, ConfigError> {
    let root = TempDir::new().expect("temp root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_deployment(root.path())
}

#[test]
fn shell_table_defaults_and_bounds() {
    let config = load("").expect("an absent table loads");
    assert_eq!(config.shell, None);
    let resolved = config.shell_config();
    assert_eq!(resolved.max_active, 8);
    assert_eq!(resolved.buffer_bytes, 1_048_576);
    assert_eq!(resolved.max_active, DEFAULT_SESSION_MAX_ACTIVE as usize);
    assert_eq!(resolved.buffer_bytes, DEFAULT_SESSION_BUFFER_BYTES as usize);

    let explicit =
        load("[shell]\nsession_max_active = 64\nsession_buffer_bytes = 16777216\n").expect("loads");
    let resolved = explicit.shell_config();
    assert_eq!(resolved.max_active, SESSION_MAX_ACTIVE_MAX as usize);
    assert_eq!(resolved.buffer_bytes, SESSION_BUFFER_MAX_BYTES as usize);

    let low = load("[shell]\nsession_max_active = 1\nsession_buffer_bytes = 65536\n")
        .expect("the lower bounds load");
    let resolved = low.shell_config();
    assert_eq!(resolved.max_active, SESSION_MAX_ACTIVE_MIN as usize);
    assert_eq!(resolved.buffer_bytes, SESSION_BUFFER_MIN_BYTES as usize);

    for text in [
        "[shell]\nsession_max_active = 0\n",
        "[shell]\nsession_max_active = 65\n",
    ] {
        let error = load(text).expect_err("an out-of-range ceiling is refused");
        assert_eq!(error.code, ErrorCode::ConfigInvalid, "{text}");
        assert_eq!(error.field(), Some("shell.session_max_active"), "{text}");
    }
    for text in [
        "[shell]\nsession_buffer_bytes = 1024\n",
        "[shell]\nsession_buffer_bytes = 16777217\n",
    ] {
        let error = load(text).expect_err("an out-of-range buffer is refused");
        assert_eq!(error.code, ErrorCode::ConfigInvalid, "{text}");
        assert_eq!(error.field(), Some("shell.session_buffer_bytes"), "{text}");
    }
}

#[test]
fn an_unknown_shell_key_is_rejected() {
    let error = load("[shell]\nunknown_key = 1\n").expect_err("an unknown key is rejected");
    assert!(error.to_string().contains("unknown"), "{error}");
}
