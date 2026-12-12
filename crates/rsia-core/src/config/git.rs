//! Operator-configured SSH git remotes (spec 258).
//!
//! A remote names one [`ResolvedSshHost`] profile and one SSH URL. The URL is
//! parsed and validated here, never shelled out: the daemon builds argv itself
//! from these typed values. A URL must agree with its profile host, port, and
//! user, so a profile edit and a remote edit cannot silently point at two
//! different servers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ConfigError, ResolvedSshHost};

/// The longest accepted remote id, in bytes.
pub const GIT_REMOTE_ID_MAX_BYTES: usize = 64;
/// The longest accepted remote URL, in bytes.
pub const GIT_REMOTE_URL_MAX_BYTES: usize = 4096;
/// The longest accepted remote user name, in bytes.
const GIT_REMOTE_USER_MAX_BYTES: usize = 64;
/// The longest accepted remote host name, in bytes.
const GIT_REMOTE_HOST_MAX_BYTES: usize = 253;
/// The port assumed when a URL omits one.
const DEFAULT_SSH_PORT: u16 = 22;

/// The `[git]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct GitConfig {
    /// The operator-registered remotes, keyed by id.
    pub remotes: BTreeMap<String, GitRemoteConfig>,
}

/// One `[git.remotes.<id>]` table as written by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitRemoteConfig {
    /// The SSH URL, either `ssh://user@host[:port]/path` or `user@host:path`.
    pub url: String,
    /// The `[ssh.hosts.<id>]` profile the URL must agree with.
    pub ssh_host: String,
}

/// One remote URL after parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitUrl {
    /// The URL exactly as written.
    pub text: String,
    /// The remote host name.
    pub host: String,
    /// The remote SSH port.
    pub port: u16,
    /// The remote login name.
    pub user: String,
    /// The repository path, without a leading slash.
    pub path: String,
}

/// One remote after validation against its SSH profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGitRemote {
    /// The table key.
    pub id: String,
    /// The parsed URL.
    pub url: GitUrl,
    /// The profile the URL agrees with.
    pub ssh_host: ResolvedSshHost,
}

impl GitConfig {
    /// Validate every remote against the resolved SSH profiles.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `git.remotes.<id>` for a malformed id,
    /// `git.remotes.<id>.url` for an unsupported or mismatched URL, and
    /// `git.remotes.<id>.ssh_host` for an unknown profile.
    pub fn resolve(
        &self,
        profiles: &BTreeMap<String, ResolvedSshHost>,
    ) -> Result<BTreeMap<String, ResolvedGitRemote>, ConfigError> {
        let mut resolved = BTreeMap::new();
        for (id, config) in &self.remotes {
            if !is_valid_remote_id(id) {
                return Err(ConfigError::invalid(
                    format!("git.remotes.{id}"),
                    "remote id must match [a-z0-9][a-z0-9_-]{0,63}",
                ));
            }
            let field = |name: &str| format!("git.remotes.{id}.{name}");
            let url = parse_git_url(&config.url)
                .map_err(|message| ConfigError::invalid(field("url"), message))?;
            let Some(profile) = profiles.get(&config.ssh_host) else {
                return Err(ConfigError::invalid(
                    field("ssh_host"),
                    format!("no [ssh.hosts.{}] profile", config.ssh_host),
                ));
            };
            if url.host != profile.address || url.port != profile.port || url.user != profile.user {
                return Err(ConfigError::invalid(
                    field("url"),
                    "url host, port, and user must match its ssh profile",
                ));
            }
            resolved.insert(
                id.clone(),
                ResolvedGitRemote {
                    id: id.clone(),
                    url,
                    ssh_host: profile.clone(),
                },
            );
        }
        Ok(resolved)
    }
}

impl super::DeploymentConfig {
    /// Resolve the configured remotes against the configured profiles.
    ///
    /// An absent `[git]` table resolves to an empty map.
    ///
    /// # Errors
    ///
    /// Returns the profile errors of [`super::DeploymentConfig::ssh_profiles`]
    /// or the remote errors of [`GitConfig::resolve`].
    pub fn git_remotes(&self) -> Result<BTreeMap<String, ResolvedGitRemote>, ConfigError> {
        let profiles = self.ssh_profiles()?;
        match &self.git {
            Some(git) => git.resolve(&profiles),
            None => Ok(BTreeMap::new()),
        }
    }
}

/// Parse one configured remote URL.
///
/// Only SSH forms are accepted: `ssh://user@host[:port]/path` and
/// `user@host:path`. `https`, `http`, `file`, and `ext::` are rejected, as are
/// whitespace, control characters, `?`, and `#`.
///
/// # Errors
///
/// Returns a human-readable message naming the first failed rule.
pub fn parse_git_url(raw: &str) -> Result<GitUrl, String> {
    if raw.is_empty() {
        return Err("url must not be empty".into());
    }
    if raw.len() > GIT_REMOTE_URL_MAX_BYTES {
        return Err("url is too long".into());
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("url must not contain whitespace or control characters".into());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("url must not contain a query or fragment".into());
    }
    if raw.starts_with("ext:") {
        return Err("ext:: URLs are not allowed".into());
    }
    let (user, host, port, path) = if let Some(rest) = raw.strip_prefix("ssh://") {
        parse_ssh_scheme(rest)?
    } else if raw.contains("://") {
        return Err("only ssh:// URLs are supported".into());
    } else {
        parse_scp_like(raw)?
    };
    Ok(GitUrl {
        text: raw.to_owned(),
        host,
        port,
        user,
        path,
    })
}

fn parse_ssh_scheme(rest: &str) -> Result<(String, String, u16, String), String> {
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| "url must include a repository path".to_owned())?;
    let path = path.trim_start_matches('/');
    if path.is_empty() {
        return Err("url must include a repository path".into());
    }
    if authority.matches('@').count() != 1 {
        return Err("url must include exactly one user@host".into());
    }
    let (user, host_port) = authority
        .split_once('@')
        .ok_or_else(|| "url must include a user".to_owned())?;
    validate_user(user)?;
    let (host, port) = match host_port.split_once(':') {
        Some((host, port_text)) => {
            if port_text.contains(':') {
                return Err("port is not a number".into());
            }
            let port: u16 = port_text
                .parse()
                .map_err(|_| "port is not a number".to_owned())?;
            if port == 0 {
                return Err("port must be between 1 and 65535".into());
            }
            (host, port)
        }
        None => (host_port, DEFAULT_SSH_PORT),
    };
    validate_host(host)?;
    Ok((user.to_owned(), host.to_owned(), port, path.to_owned()))
}

fn parse_scp_like(raw: &str) -> Result<(String, String, u16, String), String> {
    let (left, path) = raw
        .split_once(':')
        .ok_or_else(|| "url must include a repository path".to_owned())?;
    let path = path.trim_start_matches('/');
    if path.is_empty() {
        return Err("url must include a repository path".into());
    }
    let (user, host) = left
        .split_once('@')
        .ok_or_else(|| "url must include a user".to_owned())?;
    validate_user(user)?;
    validate_host(host)?;
    Ok((
        user.to_owned(),
        host.to_owned(),
        DEFAULT_SSH_PORT,
        path.to_owned(),
    ))
}

fn validate_user(user: &str) -> Result<(), String> {
    if user.is_empty() {
        return Err("user must not be empty".into());
    }
    if user.len() > GIT_REMOTE_USER_MAX_BYTES {
        return Err("user is too long".into());
    }
    if user.starts_with('-') {
        return Err("user must not start with '-'".into());
    }
    if user.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("user must not contain whitespace or control characters".into());
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    if host.len() > GIT_REMOTE_HOST_MAX_BYTES {
        return Err("host is too long".into());
    }
    if host.starts_with('-') {
        return Err("host must not start with '-'".into());
    }
    if host.chars().any(|ch| {
        ch.is_whitespace() || ch.is_control() || matches!(ch, '[' | ']' | ':' | '@' | '/')
    }) {
        return Err("host must be a literal host or IP".into());
    }
    Ok(())
}

fn is_valid_remote_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    id.len() <= GIT_REMOTE_ID_MAX_BYTES
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::{GitConfig, GitRemoteConfig, ResolvedSshHost, parse_git_url};

    fn profile(root: &Path) -> ResolvedSshHost {
        ResolvedSshHost {
            id: "github".into(),
            address: "github.com".into(),
            user: "git".into(),
            port: 22,
            identity_file: root.join("id_ed25519"),
            known_hosts: root.join("known_hosts"),
            timeout_ms: 30_000,
        }
    }

    #[test]
    fn an_ssh_scheme_url_resolves_against_the_matching_profile() {
        let url = parse_git_url("ssh://git@github.com:22/jasen215/rsia.git").unwrap();
        assert_eq!(url.host, "github.com");
        assert_eq!(url.port, 22);
        assert_eq!(url.user, "git");
        assert_eq!(url.path, "jasen215/rsia.git");
    }

    #[test]
    fn a_scp_like_url_resolves_against_the_matching_profile() {
        let url = parse_git_url("git@github.com:jasen215/rsia.git").unwrap();
        assert_eq!(url.text, "git@github.com:jasen215/rsia.git");
        assert_eq!(url.host, "github.com");
        assert_eq!(url.port, 22);
        assert_eq!(url.user, "git");
    }

    #[test]
    fn a_repository_path_never_keeps_a_leading_slash() {
        for raw in [
            "ssh://git@github.com:22//jasen215/rsia.git",
            "git@github.com:/jasen215/rsia.git",
        ] {
            let url = parse_git_url(raw).unwrap();
            assert_eq!(url.path, "jasen215/rsia.git", "{raw}");
        }
    }

    #[test]
    fn https_file_and_ext_urls_are_rejected() {
        for raw in [
            "https://github.com/jasen215/rsia.git",
            "http://github.com/jasen215/rsia.git",
            "file:///tmp/rsia.git",
            "ext::sh -c touch% /tmp/pwned",
        ] {
            assert!(parse_git_url(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn a_host_port_or_user_mismatch_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let profiles = BTreeMap::from([("github".to_owned(), profile(root.path()))]);
        for raw in [
            "ssh://git@gitlab.com:22/jasen215/rsia.git",
            "ssh://git@github.com:2222/jasen215/rsia.git",
            "ssh://root@github.com:22/jasen215/rsia.git",
        ] {
            let table = GitConfig {
                remotes: BTreeMap::from([(
                    "origin".to_owned(),
                    GitRemoteConfig {
                        url: raw.to_owned(),
                        ssh_host: "github".to_owned(),
                    },
                )]),
            };
            let error = table.resolve(&profiles).unwrap_err();
            assert_eq!(
                error.field.as_deref(),
                Some("git.remotes.origin.url"),
                "{raw}"
            );
        }
    }

    #[test]
    fn an_unknown_ssh_host_is_rejected() {
        let table = GitConfig {
            remotes: BTreeMap::from([(
                "origin".to_owned(),
                GitRemoteConfig {
                    url: "git@github.com:jasen215/rsia.git".into(),
                    ssh_host: "missing".into(),
                },
            )]),
        };
        let error = table.resolve(&BTreeMap::new()).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("git.remotes.origin.ssh_host"));
    }

    #[test]
    fn an_invalid_remote_id_is_rejected() {
        let long = "a".repeat(65);
        for id in ["", "Origin", "-origin", "or.igin", long.as_str()] {
            let table = GitConfig {
                remotes: BTreeMap::from([(
                    id.to_owned(),
                    GitRemoteConfig {
                        url: "git@github.com:jasen215/rsia.git".into(),
                        ssh_host: "github".into(),
                    },
                )]),
            };
            assert!(table.resolve(&BTreeMap::new()).is_err(), "{id:?}");
        }
    }

    #[test]
    fn a_url_with_whitespace_control_query_or_a_leading_dash_host_is_rejected() {
        for raw in [
            "git@github.com:jasen 215/rsia.git",
            "git@github.com:jasen\n215/rsia.git",
            "ssh://git@github.com:22/rsia.git?x=1",
            "ssh://git@github.com:22/rsia.git#frag",
            "ssh://git@-oProxyCommand=x:22/rsia.git",
            "ssh://git@github.com:0/rsia.git",
            "ssh://git@[::1]:22/rsia.git",
            "ssh://git@/rsia.git",
            "ssh://git@github.com:22///",
        ] {
            assert!(parse_git_url(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn a_url_without_a_user_is_rejected() {
        assert!(parse_git_url("ssh://github.com/jasen215/rsia.git").is_err());
        assert!(parse_git_url("github.com:jasen215/rsia.git").is_err());
    }

    #[test]
    fn an_unknown_field_is_rejected() {
        let text = r#"
remotes:
  origin:
    url: git@github.com:jasen215/rsia.git
    ssh_host: github
    token_ref: store:git/origin
"#;
        let error = serde_yaml_ng::from_str::<GitConfig>(text).unwrap_err();
        assert!(error.to_string().contains("token_ref"), "{error}");
    }
}
