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

#[test]
fn foreground_budget_defaults_to_fifteen_seconds_and_zero_disables_it() {
    let absent = load("").expect("an absent table loads");
    assert_eq!(absent.foreground_budget_ms(), 15_000);
    assert_eq!(
        absent.foreground_budget_ms(),
        rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS
    );
    let empty = load("[shell]\n").expect("an empty table loads");
    assert_eq!(empty.foreground_budget_ms(), 15_000);

    let off = load("[shell]\nforeground_budget_ms = 0\n").expect("zero loads");
    assert_eq!(off.foreground_budget_ms(), 0);

    let explicit = load("[shell]\nforeground_budget_ms = 7500\n").expect("a value loads");
    assert_eq!(explicit.foreground_budget_ms(), 7_500);
    assert_eq!(
        explicit.shell_config(),
        absent.shell_config(),
        "the budget is not a session limit"
    );
}

#[test]
fn foreground_budget_bounds_are_inclusive_and_out_of_range_values_are_refused() {
    for value in [
        rsia_core::config::FOREGROUND_BUDGET_MIN_MS,
        rsia_core::config::FOREGROUND_BUDGET_MAX_MS,
    ] {
        let config = load(&format!("[shell]\nforeground_budget_ms = {value}\n"))
            .unwrap_or_else(|error| panic!("{value} loads: {error}"));
        assert_eq!(config.foreground_budget_ms(), value);
    }
    for value in ["1", "249", "30001", "4294967296"] {
        let text = format!("[shell]\nforeground_budget_ms = {value}\n");
        let error = load(&text).expect_err("an out-of-range budget is refused");
        assert_eq!(error.code, ErrorCode::ConfigInvalid, "{text}");
        assert_eq!(error.field(), Some("shell.foreground_budget_ms"), "{text}");
    }
}

/// The `[shell.git] remember` switch: absent, `session` and `off` load, and an
/// unknown value is refused by name.
#[test]
fn shell_git_remember_switch_defaults_on_and_accepts_off() {
    let absent = load("").expect("an absent table loads");
    assert!(absent.remember_git_session());
    let empty = load("[shell]\n").expect("an empty shell table loads");
    assert!(empty.remember_git_session());
    let no_table = load("[shell.git]\n").expect("an empty git table loads");
    assert!(no_table.remember_git_session());

    let session = load("[shell.git]\nremember = \"session\"\n").expect("session loads");
    assert!(session.remember_git_session());
    let off = load("[shell.git]\nremember = \"off\"\n").expect("off loads");
    assert!(!off.remember_git_session());

    let error = load("[shell.git]\nremember = \"always\"\n").expect_err("an unknown value");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(error.to_string().contains("shell.git.remember"), "{error}");

    let error = load("[shell.git]\nunknown_key = 1\n").expect_err("an unknown key");
    assert!(error.to_string().contains("unknown"), "{error}");
}
