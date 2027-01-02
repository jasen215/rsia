#![allow(dead_code, unused_imports)]
//! The host environment model: inheritance, the named deny set, and the
//! non-interactive values that keep a child from waiting on a terminal.

use rsia_core::process::env::{
    HOST_DENY_GIT, HOST_DENY_PREFIXES, HOST_DENY_SECRETS, NON_INTERACTIVE_ENV, SANITIZED_KEYS,
    host_env, host_env_from_process, is_denied, is_sanitized,
};
use rsia_core::tools::shell::{CommandPolicy, EnvModel, build_env};

fn pair(key: &str, value: &str) -> (String, String) {
    (key.to_owned(), value.to_owned())
}

fn value_of<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

#[test]
fn every_deny_entry_is_covered_by_a_case() {
    for key in HOST_DENY_SECRETS
        .iter()
        .chain(HOST_DENY_GIT.iter())
        .chain(SANITIZED_KEYS.iter())
    {
        assert!(is_denied(key), "{key} must be denied");
        let required = NON_INTERACTIVE_ENV
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| *value);
        let env = host_env(&[pair(key, "inherited")], &[]);
        match required {
            Some(value) => assert_eq!(value_of(&env, key), Some(value), "{key}"),
            None => assert!(value_of(&env, key).is_none(), "{key} survived inheritance"),
        }
        let env = host_env(&[], &[pair(key, "override")]);
        match required {
            Some(value) => assert_eq!(value_of(&env, key), Some(value), "{key}"),
            None => assert!(value_of(&env, key).is_none(), "{key} survived an override"),
        }
    }
}

#[test]
fn every_deny_prefix_is_covered_by_a_case() {
    for prefix in HOST_DENY_PREFIXES {
        let key = format!("{prefix}example");
        assert!(is_denied(&key), "{key} must be denied");
        assert!(value_of(&host_env(&[pair(&key, "v")], &[]), &key).is_none());
    }
}

#[test]
fn an_explicit_override_cannot_bypass_the_deny_table() {
    let env = host_env(
        &[pair("PATH", "/usr/bin")],
        &[
            pair("OPENAI_API_KEY", "secret"),
            pair("GIT_CONFIG_COUNT", "9"),
        ],
    );
    assert!(value_of(&env, "OPENAI_API_KEY").is_none());
    assert_eq!(value_of(&env, "GIT_CONFIG_COUNT"), Some("2"));
    assert_eq!(value_of(&env, "PATH"), Some("/usr/bin"));
}

#[test]
fn a_value_with_a_nul_is_dropped() {
    let env = host_env(&[pair("PATH", "/bin\0bad")], &[]);
    assert!(value_of(&env, "PATH").is_none());
}

#[test]
fn the_non_interactive_required_values_are_exact() {
    let env = host_env(&[], &[]);
    for (key, value) in NON_INTERACTIVE_ENV {
        assert_eq!(value_of(&env, key), Some(*value), "{key}");
    }
    assert_eq!(value_of(&env, "GIT_TERMINAL_PROMPT"), Some("0"));
    assert_eq!(value_of(&env, "GIT_ANSWER_PROMPT"), None);
}

#[test]
fn the_host_git_neutralizes_only_the_retained_keys() {
    let env = host_env(&[], &[]);
    assert_eq!(value_of(&env, "GIT_CONFIG_NOSYSTEM"), Some("1"));
    assert_eq!(value_of(&env, "GIT_CONFIG_COUNT"), Some("2"));
    assert_eq!(value_of(&env, "GIT_CONFIG_KEY_0"), Some("core.hooksPath"));
    assert_eq!(value_of(&env, "GIT_CONFIG_VALUE_0"), Some("/dev/null"));
    assert_eq!(value_of(&env, "GIT_CONFIG_KEY_1"), Some("core.sshCommand"));
    assert_eq!(
        value_of(&env, "GIT_CONFIG_VALUE_1"),
        Some(
            "ssh -T -o BatchMode=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=30"
        )
    );
}

#[test]
fn the_whitelist_model_is_unchanged() {
    let mut policy = CommandPolicy::new(vec![], vec![], vec![]);
    policy.env_model = EnvModel::Whitelist;
    policy.shell_env_passthrough = vec!["PATH".to_owned(), "RSIA_MODE".to_owned()];
    let env = build_env(&policy, |key| Some(format!("/{key}")));
    assert_eq!(env, vec![pair("PATH", "/PATH")]);
}

#[test]
fn the_whitelist_model_does_not_name_a_sanitized_key() {
    assert!(is_sanitized("GIT_CONFIG_COUNT"));
    assert!(!is_sanitized("PATH"));
}

#[test]
fn the_daemon_environment_is_inherited() {
    let env = host_env_from_process();
    assert!(env.iter().any(|(key, _)| key == "PATH"));
    assert_eq!(value_of(&env, "TERM"), Some("dumb"));
    let required: Vec<&str> = NON_INTERACTIVE_ENV.iter().map(|(key, _)| *key).collect();
    for key in HOST_DENY_SECRETS {
        assert!(
            value_of(&env, key).is_none() || required.contains(key),
            "{key}"
        );
    }
}

#[test]
fn the_sandbox_model_and_the_host_model_do_not_drift_silently() {
    use std::path::Path;
    let inherited = vec![
        pair("PATH", "/usr/bin"),
        pair("OPENAI_API_KEY", "secret"),
        pair("RSIA_DAEMON_TOKEN", "secret"),
        pair("TERM", "xterm"),
    ];
    let sandbox = rsia_core::sandbox::env::sanitize(&inherited, Path::new("/tmp/rsia"), None);
    for key in ["OPENAI_API_KEY", "RSIA_DAEMON_TOKEN"] {
        assert!(
            value_of(&sandbox, key).is_none(),
            "{key} reached the sandbox"
        );
    }
    for (key, _) in &sandbox {
        assert!(
            rsia_core::process::env::PASSTHROUGH.contains(&key.as_str())
                || key.starts_with("GIT_")
                || key == "SSH_AUTH_SOCK"
                || key.starts_with("RSIA_SANDBOX")
                || key.starts_with("XDG_")
                || key.starts_with("http_")
                || key.starts_with("https_")
                || key.starts_with("all_")
                || key.starts_with("no_"),
            "unexpected sandbox key {key}"
        );
    }
    let host = host_env(&inherited, &[]);
    for key in ["OPENAI_API_KEY", "RSIA_DAEMON_TOKEN"] {
        assert!(value_of(&host, key).is_none(), "{key} reached the host");
    }
    assert_eq!(value_of(&host, "PATH"), Some("/usr/bin"));
    assert_eq!(value_of(&host, "TERM"), Some("dumb"));
}
