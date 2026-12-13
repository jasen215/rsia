//! The non-interactive Git environment (spec 259 §5.4).

use std::path::Path;

/// Build the fixed Git environment for one host operation.
///
/// `empty_config` must exist; callers create it in their private temp
/// directory. The returned pairs are inserted into a cleared child
/// environment.
#[must_use]
pub fn non_interactive_git_env(
    empty_config: &Path,
    home: &Path,
    ssh_command: &str,
) -> Vec<(String, String)> {
    non_interactive_git_env_with_home(empty_config, home, ssh_command)
}

/// Build the fixed Git environment with an explicit HOME.
///
/// The explicit remote path passes its private temporary home. The discovered
/// path passes the operator home that `ssh -G` resolved with, so OpenSSH reads
/// the same configuration during execution. `GIT_CONFIG_GLOBAL`,
/// `GIT_CONFIG_SYSTEM`, and `GIT_CONFIG_NOSYSTEM` still keep Git itself away
/// from the user's Git configuration.
#[must_use]
pub fn non_interactive_git_env_with_home(
    empty_config: &Path,
    home: &Path,
    ssh_command: &str,
) -> Vec<(String, String)> {
    vec![
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ("GIT_ASKPASS".into(), String::new()),
        ("SSH_ASKPASS".into(), String::new()),
        ("GCM_INTERACTIVE".into(), "Never".into()),
        ("GIT_PAGER".into(), "cat".into()),
        ("GIT_EDITOR".into(), "true".into()),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        (
            "GIT_CONFIG_GLOBAL".into(),
            empty_config.to_string_lossy().into_owned(),
        ),
        (
            "GIT_CONFIG_SYSTEM".into(),
            empty_config.to_string_lossy().into_owned(),
        ),
        ("GIT_SSH_COMMAND".into(), ssh_command.to_owned()),
        ("HOME".into(), home.to_string_lossy().into_owned()),
    ]
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::non_interactive_git_env;
    use super::non_interactive_git_env_with_home;

    #[test]
    fn non_interactive_git_env_is_exact() {
        let env = non_interactive_git_env(
            Path::new("/tmp/empty"),
            Path::new("/tmp/home"),
            "/usr/bin/ssh -F /dev/null",
        );
        assert_eq!(env.len(), 11);
        let get = |key: &str| {
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("GIT_TERMINAL_PROMPT"), Some("0"));
        assert_eq!(get("GIT_ASKPASS"), Some(""));
        assert_eq!(get("SSH_ASKPASS"), Some(""));
        assert_eq!(get("GCM_INTERACTIVE"), Some("Never"));
        assert_eq!(get("GIT_PAGER"), Some("cat"));
        assert_eq!(get("GIT_EDITOR"), Some("true"));
        assert_eq!(get("GIT_CONFIG_NOSYSTEM"), Some("1"));
        assert_eq!(get("GIT_CONFIG_GLOBAL"), Some("/tmp/empty"));
        assert_eq!(get("GIT_CONFIG_SYSTEM"), Some("/tmp/empty"));
        assert_eq!(get("GIT_SSH_COMMAND"), Some("/usr/bin/ssh -F /dev/null"));
        assert_eq!(get("HOME"), Some("/tmp/home"));
        assert!(!env.iter().any(|(key, _)| key == "SSH_AUTH_SOCK"));
        assert!(!env.iter().any(|(key, _)| key == "GIT_SSH"));
    }

    #[test]
    fn an_empty_path_is_preserved() {
        let env = non_interactive_git_env(Path::new("/tmp/empty"), Path::new("/tmp/home"), "ssh");
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "GIT_ASKPASS")
                .map(|(_, value)| value.as_str()),
            Some("")
        );
    }

    #[test]
    fn the_explicit_home_is_used_verbatim() {
        let env = non_interactive_git_env_with_home(
            Path::new("/tmp/empty"),
            Path::new("/home/operator"),
            "ssh",
        );
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "HOME")
                .map(|(_, value)| value.as_str()),
            Some("/home/operator")
        );
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "GIT_CONFIG_GLOBAL")
                .map(|(_, value)| value.as_str()),
            Some("/tmp/empty")
        );
    }
}
