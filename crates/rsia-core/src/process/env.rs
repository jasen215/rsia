//! Environment models for child processes.
//!
//! The sandbox path rebuilds a child environment from a small allowlist. The
//! host path inherits the daemon's environment and removes a named deny set.
//! Both paths share the exact sanitized list so a later change cannot make
//! them drift silently.

use std::collections::BTreeMap;

/// The environment keys the sandbox path passes by default, in stable order.
pub const PASSTHROUGH: &[&str] = &[
    "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "SHELL", "USER",
    "LOGNAME",
];

/// Exact variables removed from every sandboxed child.
pub const SANITIZED_KEYS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

/// Whole variable families removed from every sandboxed child.
///
/// `GIT_` is structural for the sandbox: a parent `GIT_DIR`, `GIT_WORK_TREE`,
/// or `GIT_CONFIG_*` must never reach the child. The host model keeps the
/// non-interactive `GIT_*` values it sets itself, so it uses its own prefix
/// set below.
pub const SANITIZED_PREFIXES: &[&str] = &["DYLD_", "GIT_", "RSIA_"];

/// Secret and credential-location variables the host model never inherits.
///
/// This list is not a security boundary: a child with the daemon's uid can
/// still read a credential file it can locate. It prevents accidental
/// propagation, and every new secret name must be added here first.
pub const HOST_DENY_SECRETS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "FIREWORKS_API_KEY",
    "TOGETHER_API_KEY",
    "PERPLEXITY_API_KEY",
    "XAI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AZURE_CLIENT_SECRET",
    "AZURE_CONFIG_DIR",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "KUBECONFIG",
    "NETRC",
    "DOCKER_CONFIG",
];

/// Structural git variables that must not come from the parent.
pub const HOST_DENY_GIT: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
];

/// Non-interactive bash startup-behavior keys the host child never inherits
/// (spec 52.2 §3.2 R6).
///
/// Non-interactive bash sources `BASH_ENV`; `ENV`, `SHELLOPTS`, `BASHOPTS`,
/// `CDPATH`, `GLOBIGNORE`, `IFS`, and `PS4` change how the shell parses or
/// expands the command. The table applies to inherited values and to caller
/// overrides alike, because [`host_env`] filters both through [`is_denied`].
pub const HOST_DENY_STARTUP_KEYS: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "CDPATH",
    "GLOBIGNORE",
    "IFS",
    "PS4",
];

/// Startup-behavior key prefixes removed from the host child (spec 52.2 §3.2
/// R6). Exported bash functions arrive as `BASH_FUNC_<name>%%`.
pub const HOST_DENY_STARTUP_PREFIXES: &[&str] = &["BASH_FUNC_"];

/// Prefixes removed from the host child, on top of [`SANITIZED_PREFIXES`]'s
/// `DYLD_` and `RSIA_` entries.
pub const HOST_DENY_PREFIXES: &[&str] = &["DYLD_", "GIT_CONFIG_", "RSIA_", "CARGO_REGISTRIES_"];

/// The non-interactive values every host child receives, in fixed order.
pub const NON_INTERACTIVE_ENV: &[(&str, &str)] = &[
    ("GIT_EDITOR", "true"),
    ("GIT_SEQUENCE_EDITOR", "true"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_ASKPASS", "true"),
    ("SSH_ASKPASS_REQUIRE", "never"),
    ("EDITOR", "true"),
    ("VISUAL", "true"),
    ("PAGER", "cat"),
    ("GIT_PAGER", "cat"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("NO_COLOR", "1"),
    ("TERM", "dumb"),
];

/// Command-scope git configuration that neutralizes repository hooks and pins
/// the Host shell SSH command (spec 232, 313.3 §3.1).
pub const HOST_GIT_CONFIG: &[(&str, &str)] = &[
    ("core.hooksPath", "/dev/null"),
    (
        "core.sshCommand",
        crate::host_ssh::command::SHELL_GIT_SSH_COMMAND,
    ),
];

/// Whether one key is in the sandbox sanitized set.
#[must_use]
pub fn is_sanitized(key: &str) -> bool {
    SANITIZED_KEYS.contains(&key)
        || SANITIZED_PREFIXES
            .iter()
            .any(|prefix| starts_with_ignore_case(key, prefix))
}

/// Whether one key is denied to a host child.
#[must_use]
pub fn is_denied(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    HOST_DENY_SECRETS.contains(&upper.as_str())
        || HOST_DENY_GIT.contains(&upper.as_str())
        || HOST_DENY_STARTUP_KEYS.contains(&upper.as_str())
        || SANITIZED_KEYS.contains(&upper.as_str())
        || HOST_DENY_PREFIXES
            .iter()
            .chain(HOST_DENY_STARTUP_PREFIXES)
            .any(|prefix| starts_with_ignore_case(&upper, prefix))
}

/// Whether `key` belongs to the parse-independent command-text scan key set
/// (spec 52.2 §3.2 R7, D27): startup-behavior keys, injection keys, and the
/// `LD_` / `DYLD_` / `GIT_CONFIG_` / `BASH_FUNC_` prefixes. Secrets and
/// `PATH` are intentionally not part of this set.
#[must_use]
pub fn is_injection_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    HOST_DENY_STARTUP_KEYS.contains(&upper.as_str())
        || HOST_DENY_GIT.contains(&upper.as_str())
        || ["LD_", "DYLD_", "GIT_CONFIG_"]
            .iter()
            .chain(HOST_DENY_STARTUP_PREFIXES)
            .any(|prefix| starts_with_ignore_case(&upper, prefix))
}

/// Build the host child environment.
///
/// Inherited values are kept unless denied or containing NUL. Explicit
/// overrides go through the same deny set. The non-interactive values and the
/// git neutralization pairs are written last, so a caller cannot override
/// them. The result is sorted by key.
#[must_use]
pub fn host_env(
    environ: &[(String, String)],
    overrides: &[(String, String)],
) -> Vec<(String, String)> {
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    for (key, value) in environ.iter().chain(overrides.iter()) {
        if is_denied(key) || value.contains('\0') {
            continue;
        }
        kept.insert(key.clone(), value.clone());
    }
    for (key, value) in NON_INTERACTIVE_ENV {
        kept.insert((*key).to_owned(), (*value).to_owned());
    }
    kept.insert("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned());
    kept.insert(
        "GIT_CONFIG_COUNT".to_owned(),
        HOST_GIT_CONFIG.len().to_string(),
    );
    for (index, (key, value)) in HOST_GIT_CONFIG.iter().enumerate() {
        kept.insert(format!("GIT_CONFIG_KEY_{index}"), (*key).to_owned());
        kept.insert(format!("GIT_CONFIG_VALUE_{index}"), (*value).to_owned());
    }
    kept.into_iter().collect()
}

/// Build the host child environment from the daemon's process environment.
#[must_use]
pub fn host_env_from_process() -> Vec<(String, String)> {
    let environ: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.into_string().ok()?;
            Some((key, value.to_string_lossy().into_owned()))
        })
        .collect();
    host_env(&environ, &[])
}

fn starts_with_ignore_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Error for a passthrough allowlist that names a sanitized key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{key}` is sanitized and cannot appear in the passthrough list")]
pub struct EnvError {
    /// The offending key.
    pub key: String,
}

/// Reject a passthrough allowlist that names a sanitized key.
///
/// # Errors
///
/// Returns the first sanitized key in declaration order.
pub fn validate_passthrough(keys: &[String]) -> Result<(), EnvError> {
    match keys.iter().find(|key| is_sanitized(key)) {
        Some(key) => Err(EnvError { key: key.clone() }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{NON_INTERACTIVE_ENV, host_env, is_denied};

    fn pair(key: &str, value: &str) -> (String, String) {
        (key.to_owned(), value.to_owned())
    }

    #[test]
    fn an_explicit_override_cannot_bypass_the_deny_table() {
        let env = host_env(&[], &[pair("OPENAI_API_KEY", "secret")]);
        assert!(!env.iter().any(|(key, _)| key == "OPENAI_API_KEY"));
    }

    #[test]
    fn a_nul_value_is_dropped() {
        let env = host_env(&[pair("PATH", "/bin\0")], &[]);
        assert!(!env.iter().any(|(key, _)| key == "PATH"));
    }

    #[test]
    fn the_non_interactive_values_are_written_last() {
        let env = host_env(&[pair("EDITOR", "vim")], &[]);
        assert!(
            env.iter()
                .any(|(key, value)| key == "EDITOR" && value == "true")
        );
        assert!(env.len() >= NON_INTERACTIVE_ENV.len());
    }

    #[test]
    fn the_host_git_neutralizes_only_the_retained_keys() {
        let env = host_env(&[], &[]);
        assert!(
            env.iter()
                .any(|(key, value)| key == "GIT_CONFIG_NOSYSTEM" && value == "1")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "GIT_CONFIG_COUNT" && value == "2")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "GIT_CONFIG_KEY_0" && value == "core.hooksPath")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "GIT_CONFIG_VALUE_0" && value == "/dev/null")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "GIT_CONFIG_KEY_1" && value == "core.sshCommand")
        );
        assert!(env.iter().any(|(key, value)| key == "GIT_CONFIG_VALUE_1"
            && value == crate::host_ssh::command::SHELL_GIT_SSH_COMMAND));
    }

    #[test]
    fn the_deny_set_is_case_insensitive_for_prefixes() {
        assert!(is_denied("rsia_session"));
        assert!(is_denied("git_config_count"));
        assert!(is_denied("cargo_registries_crates_io_token"));
    }

    #[test]
    fn every_startup_behavior_key_is_removed_from_inheritance_and_overrides() {
        for key in super::HOST_DENY_STARTUP_KEYS {
            let inherited = host_env(&[pair(key, "x")], &[]);
            assert!(
                !inherited.iter().any(|(name, _)| name == key),
                "inherited {key} must be dropped"
            );
            let overridden = host_env(&[], &[pair(key, "x")]);
            assert!(
                !overridden.iter().any(|(name, _)| name == key),
                "explicit {key} must be dropped"
            );
        }
    }

    #[test]
    fn exported_bash_functions_are_removed_case_insensitively() {
        let env = host_env(
            &[
                pair("BASH_FUNC_foo%%", "() { echo hi; }"),
                pair("bash_func_bar%%", "x"),
            ],
            &[pair("BASH_FUNC_override%%", "() { :; }")],
        );
        assert!(
            !env.iter()
                .any(|(key, _)| key.to_ascii_uppercase().starts_with("BASH_FUNC_"))
        );
        assert!(is_denied("BASH_FUNC_ls%%"));
        assert!(is_denied("bash_env"));
    }

    #[test]
    fn the_startup_keys_leave_shell_out_and_keep_the_non_interactive_values() {
        assert!(!is_denied("SHELL"));
        let env = host_env(&[pair("PAGER", "vim"), pair("TERM", "xterm")], &[]);
        assert!(
            env.iter()
                .any(|(key, value)| key == "PAGER" && value == "cat")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "TERM" && value == "dumb")
        );
    }

    #[test]
    fn inherited_values_survive_unless_denied() {
        let env = host_env(&[pair("PATH", "/usr/bin"), pair("RSIA_MODE", "x")], &[]);
        assert!(
            env.iter()
                .any(|(key, value)| key == "PATH" && value == "/usr/bin")
        );
        assert!(!env.iter().any(|(key, _)| key == "RSIA_MODE"));
    }
}
