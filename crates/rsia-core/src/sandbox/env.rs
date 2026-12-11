//! Environment sanitation for sandboxed shell execution (spec 53 §4.3).
//!
//! The child environment is not inherited. It is rebuilt from the p52
//! passthrough list, with credential and runtime hooks removed, with a fixed
//! git block that neutralizes repository execution keys, and with the home and
//! XDG locations redirected into the per-execution sandbox directory.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::process::env::PASSTHROUGH;
use rsia_extension::{GitAuthor, ProxyEndpoint};

use super::roots::{TOOLCHAIN_HOME_VARS, toolchain_env_roots};

/// Exact variable names removed from every sandboxed child.
const SANITIZED_KEYS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

/// Whole variable families removed from every sandboxed child.
///
/// `GIT_` is structural: a parent `GIT_DIR`, `GIT_WORK_TREE`, or `GIT_CONFIG_*`
/// must never reach the child, even if a future passthrough change names one.
const SANITIZED_PREFIXES: &[&str] = &["DYLD_", "GIT_", "RSIA_"];

/// The redirects every child receives, in this fixed trailing order.
const REDIRECTS: &[&str] = &[
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

/// The two system git settings every sandboxed child receives (spec 232 §3.3).
///
/// They suppress host configuration and interactive credential prompts.
const GIT_SYSTEM_ENV: &[(&str, &str)] =
    &[("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0")];

/// The command-scope git pairs every sandboxed child receives (spec 232 §3.3).
///
/// These outrank repository configuration, so a workspace `.git/config` cannot
/// choose the helper, hook path, fsmonitor, ssh command, editor, or signing
/// flags git uses. `GIT_CONFIG_COUNT` is derived from this table.
const GIT_CONFIG: &[(&str, &str)] = &[
    ("credential.helper", ""),
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.sshCommand", "false"),
    ("core.editor", "true"),
    ("sequence.editor", "true"),
    ("commit.gpgsign", "false"),
    ("tag.gpgsign", "false"),
];

/// The proxy variables every proxied child receives, in this fixed order.
///
/// Both cases are set because tools disagree about which they read. They are
/// not passthrough keys, so an inherited value can never survive.
const PROXY_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "WS_PROXY",
    "WSS_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "ws_proxy",
    "wss_proxy",
];

/// `NO_PROXY` is explicitly empty: any host in it would form a bypass.
const NO_PROXY_KEYS: &[&str] = &["NO_PROXY", "no_proxy"];

/// Whether one key belongs to the frozen sanitized set.
///
/// A passthrough list that names a sanitized key is a configuration error, not
/// a silently ignored entry, so the shell path and the sandbox path cannot
/// disagree about what a child receives.
#[must_use]
pub fn is_sanitized(key: &str) -> bool {
    SANITIZED_KEYS.contains(&key)
        || SANITIZED_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

/// Error for a passthrough allowlist that names a sanitized key.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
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

/// Rebuild the child environment from a cleaned passthrough list.
///
/// Only p52's [`PASSTHROUGH`] keys survive, minus the sanitized set and minus
/// the redirects. The kept entries are sorted by key and deduplicated.
/// Toolchain names are then read from the whole `env` slice (including keys
/// outside `PASSTHROUGH`), inherited values of those names are dropped, and
/// the resolver re-derives them. The fixed git block is injected next: two
/// system settings, then one command-scope key/value pair per `GIT_CONFIG`
/// entry. The five redirects are appended in their fixed order, all pointing
/// at `sandbox_tmp`.
#[must_use]
pub fn sanitize(
    env: &[(String, String)],
    sandbox_tmp: &Path,
    proxy: Option<ProxyEndpoint>,
) -> Vec<(String, String)> {
    sanitize_with_author(env, sandbox_tmp, proxy, None, None, None)
}

/// The SSH values one execution injects when the relay is ready.
#[derive(Debug, Clone, Copy)]
pub struct SshEnv<'a> {
    /// The finished `core.sshCommand` value.
    pub command: &'a str,
    /// The absolute sandbox path of the per-execution agent relay.
    pub auth_sock: &'a str,
    /// The sandbox-visible directory holding the private `ssh` wrapper.
    ///
    /// It is prepended to the child `PATH`, so a bare `ssh` resolves to the
    /// wrapper before any host or toolchain binary.
    pub bin_dir: &'a str,
}

/// [`sanitize`] with an optional agent identity.
///
/// The four `GIT_AUTHOR_*`/`GIT_COMMITTER_*` variables are added after the
/// sanitized-prefix sweep, so an inherited `GIT_AUTHOR_*` can never survive:
/// the agent value wins. `credential_client` is the finished
/// `credential.helper` value from `credential::helper_value`; when present it
/// appends one pair at the tail of the command-scope block. `ssh` replaces the
/// `core.sshCommand` value, injects `SSH_AUTH_SOCK`, and prepends its
/// `bin_dir` to the child `PATH`; it never adds a command-scope pair. This
/// module never names the client subcommand or quotes the cli path itself.
#[must_use]
pub fn sanitize_with_author(
    env: &[(String, String)],
    sandbox_tmp: &Path,
    proxy: Option<ProxyEndpoint>,
    git_author: Option<&GitAuthor>,
    credential_client: Option<&str>,
    ssh: Option<SshEnv<'_>>,
) -> Vec<(String, String)> {
    let mut kept: Vec<(String, String)> = env
        .iter()
        .filter(|(key, _)| PASSTHROUGH.contains(&key.as_str()))
        .filter(|(key, _)| !is_sanitized(key))
        .filter(|(key, _)| !REDIRECTS.contains(&key.as_str()))
        .cloned()
        .collect();
    kept.sort_by(|left, right| left.0.cmp(&right.0));
    kept.dedup_by(|left, right| left.0 == right.0);
    // None of these names is in `PASSTHROUGH` today, so the filter above
    // already drops them. Keep the sweep as defence in depth: a later
    // passthrough change must not let a parent value survive.
    kept.retain(|(key, _)| {
        !TOOLCHAIN_HOME_VARS
            .iter()
            .any(|(name, _)| *name == key.as_str())
    });
    kept.extend(
        toolchain_env_roots(&PassthroughEnv { pairs: env })
            .into_iter()
            .map(|(name, path)| (name, path.to_string_lossy().into_owned())),
    );
    kept.extend(
        GIT_SYSTEM_ENV
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    kept.push((
        "GIT_CONFIG_COUNT".to_owned(),
        (GIT_CONFIG.len() + usize::from(credential_client.is_some())).to_string(),
    ));
    kept.extend(
        GIT_CONFIG
            .iter()
            .enumerate()
            .flat_map(|(index, (key, value))| {
                let value = if *key == "core.sshCommand" {
                    ssh.map_or(*value, |ssh| ssh.command)
                } else {
                    *value
                };
                [
                    (format!("GIT_CONFIG_KEY_{index}"), (*key).to_owned()),
                    (format!("GIT_CONFIG_VALUE_{index}"), value.to_owned()),
                ]
            }),
    );
    if let Some(client) = credential_client {
        let index = GIT_CONFIG.len();
        kept.push((
            format!("GIT_CONFIG_KEY_{index}"),
            "credential.helper".to_owned(),
        ));
        kept.push((format!("GIT_CONFIG_VALUE_{index}"), client.to_owned()));
    }
    if let Some(ssh) = ssh {
        kept.push(("SSH_AUTH_SOCK".to_owned(), ssh.auth_sock.to_owned()));
        // A bare `ssh` in the child must find the wrapper before any host or
        // toolchain binary. Only SSH-enabled executions get the prefix; every
        // other entry of the inherited PATH keeps its relative order.
        // Sandbox backends are Unix-only, so `:` is the child PATH separator.
        match kept.iter_mut().find(|(key, _)| key == "PATH") {
            Some((_, value)) if value.is_empty() => *value = ssh.bin_dir.to_owned(),
            Some((_, value)) => *value = format!("{}:{value}", ssh.bin_dir),
            None => kept.push(("PATH".to_owned(), ssh.bin_dir.to_owned())),
        }
    }
    if let Some(author) = git_author {
        kept.extend(
            super::git::agent_env(author)
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value.to_owned())),
        );
    }
    kept.sort_by(|left, right| left.0.cmp(&right.0));
    let tmp = sandbox_tmp.to_string_lossy().into_owned();
    kept.extend(REDIRECTS.iter().map(|key| ((*key).to_owned(), tmp.clone())));
    if let Some(endpoint) = proxy {
        let url = format!("http://{}:{}", endpoint.host, endpoint.port);
        kept.extend(
            PROXY_KEYS
                .iter()
                .map(|key| ((*key).to_owned(), url.clone())),
        );
        kept.extend(
            NO_PROXY_KEYS
                .iter()
                .map(|key| ((*key).to_owned(), String::new())),
        );
    }
    kept
}

/// [`EnvView`] over the parent environment pairs handed to [`sanitize`].
///
/// The adapter sees the caller's whole input slice, including keys outside
/// `PASSTHROUGH`: a valid absolute toolchain root found there is re-derived
/// after the inherited value is dropped. `HOME` is still the pre-redirect host
/// home, which is what the fallback candidates are built from.
struct PassthroughEnv<'a> {
    pairs: &'a [(String, String)],
}

impl EnvView for PassthroughEnv<'_> {
    fn var_os(&self, name: &str) -> Option<OsString> {
        self.pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| OsString::from(value))
    }

    fn home(&self) -> Option<PathBuf> {
        self.var_os(home_key()).map(PathBuf::from)
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        split_path_entries(self.var_os("PATH"))
    }
}

/// The platform variable that names the user's home directory.
fn home_key() -> &'static str {
    if cfg!(windows) { "USERPROFILE" } else { "HOME" }
}

/// Split a `PATH` value into entries; an absent value contributes none.
fn split_path_entries(value: Option<OsString>) -> Vec<PathBuf> {
    value
        .map(|value| std::env::split_paths(&value).collect())
        .unwrap_or_default()
}

/// Read-only view of the host environment.
///
/// The ruleset builder never touches the process environment directly, so tests
/// can substitute a deterministic map and the production path can read the real
/// one.
pub trait EnvView: Send + Sync {
    /// The raw value of one variable.
    fn var_os(&self, name: &str) -> Option<OsString>;
    /// The user's home directory, when the platform provides one.
    fn home(&self) -> Option<PathBuf>;
    /// The entries of `PATH`, in order.
    fn path_entries(&self) -> Vec<PathBuf>;
}

/// The production [`EnvView`], backed by the process environment.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnv;

impl EnvView for SystemEnv {
    fn var_os(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn home(&self) -> Option<PathBuf> {
        self.var_os(home_key()).map(PathBuf::from)
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        split_path_entries(self.var_os("PATH"))
    }
}

/// A deterministic [`EnvView`] for tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapEnv {
    home: PathBuf,
    vars: Vec<(String, PathBuf)>,
}

impl MapEnv {
    /// Build a map with one home directory and a fixed variable list.
    #[must_use]
    pub fn from_pairs(home: PathBuf, vars: Vec<(String, PathBuf)>) -> Self {
        Self { home, vars }
    }
}

impl EnvView for MapEnv {
    fn var_os(&self, name: &str) -> Option<OsString> {
        self.vars
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone().into())
    }

    fn home(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        split_path_entries(self.var_os("PATH"))
    }
}
