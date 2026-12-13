//! Per-turn discovery of repository Git remotes (spec 264).
//!
//! The orchestrator enumerates remotes through the Git CLI, asks OpenSSH for
//! each alias's effective destination once, and returns a map of
//! [`HostGitRemote`] values. It never fails the turn: a direction that cannot
//! be resolved becomes a refusal on that remote.

mod git;
mod ssh_g;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::tools::git::remote::{
    EndpointState, GitDestination, GitEndpoint, HostGitRemote, RemoteRefusal, SshDestination,
};

/// The hard bound for one discovery-side Git or `ssh -G` invocation.
pub const DISCOVERY_COMMAND_TIMEOUT_MS: u64 = 5_000;
/// The stdout ceiling for one `ssh -G` invocation.
pub const SSH_G_STDOUT_LIMIT: usize = 256 * 1024;

/// The environment and bounds one discovery run uses.
///
/// Production snapshots the daemon process environment. Tests build a small
/// environment with a temporary `HOME` so real OpenSSH reads a fixture config.
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    env: Vec<(OsString, OsString)>,
    home: Option<PathBuf>,
    command_timeout_ms: u64,
    stdout_limit: usize,
}

/// Discover every repository remote once.
///
/// The result is the map of usable or refused remotes. The function never
/// fails the turn: a missing Git program, a non-repository working directory,
/// or a failed command yields an empty map or a per-direction refusal.
pub async fn discover_remotes(
    git: Option<&Path>,
    ssh: Option<&Path>,
    cwd: &Path,
    skip: &BTreeSet<String>,
    options: &DiscoveryOptions,
) -> BTreeMap<String, HostGitRemote> {
    let mut remotes = BTreeMap::new();
    let Some(git) = git else {
        return remotes;
    };
    if !cwd.ancestors().any(|dir| dir.join(".git").exists()) {
        return remotes;
    }
    let Ok(neutral) = tempfile::tempdir() else {
        return remotes;
    };
    let Ok(names) = git::list_remotes(git, cwd, neutral.path(), options).await else {
        return remotes;
    };
    let mut aliases: BTreeMap<String, Result<SshDestination, RemoteRefusal>> = BTreeMap::new();
    for name in names {
        if skip.contains(&name) || !git::valid_remote_name(&name) {
            continue;
        }
        let fetch = resolve_direction(
            git,
            ssh,
            cwd,
            &name,
            false,
            neutral.path(),
            options,
            &mut aliases,
        )
        .await;
        let push = resolve_direction(
            git,
            ssh,
            cwd,
            &name,
            true,
            neutral.path(),
            options,
            &mut aliases,
        )
        .await;
        remotes.insert(name.clone(), HostGitRemote::discovered(name, fetch, push));
    }
    remotes
}

#[allow(
    clippy::too_many_arguments,
    reason = "the direction and cache travel with the discovery context"
)]
async fn resolve_direction(
    git: &Path,
    ssh: Option<&Path>,
    cwd: &Path,
    name: &str,
    push: bool,
    neutral: &Path,
    options: &DiscoveryOptions,
    aliases: &mut BTreeMap<String, Result<SshDestination, RemoteRefusal>>,
) -> EndpointState {
    let raw = match git::effective_url(git, cwd, name, push, neutral, options).await {
        Ok(raw) => raw,
        Err(refusal) => return EndpointState::Refused(refusal),
    };
    let url = match git::classify_url(&raw) {
        Ok(url) => url,
        Err(refusal) => return EndpointState::Refused(refusal),
    };
    if !cfg!(unix) {
        return EndpointState::Refused(unsupported("this platform has no supported host SSH path"));
    }
    let Some(ssh) = ssh else {
        return EndpointState::Refused(unsupported("ssh was not found on the host"));
    };
    let alias = url.host.clone();
    let destination = match aliases.get(&alias) {
        Some(cached) => cached.clone(),
        None => {
            let resolved = ssh_g::resolve_alias(ssh, &alias, neutral, options).await;
            aliases.insert(alias.clone(), resolved.clone());
            resolved
        }
    };
    match destination {
        Ok(destination) => EndpointState::Ready(GitEndpoint {
            url,
            destination: GitDestination::Effective(destination),
        }),
        Err(refusal) => EndpointState::Refused(refusal),
    }
}

fn unsupported(message: impl Into<String>) -> RemoteRefusal {
    RemoteRefusal {
        code: crate::tools::git::plan::GIT_UNSUPPORTED,
        message: message.into(),
    }
}

impl DiscoveryOptions {
    /// Filter an environment snapshot for discovery.
    ///
    /// Every `GIT_*` process override, `SSH_ASKPASS`, `SSH_AUTH_SOCK`, and
    /// `DISPLAY` is dropped so Git reads its normal system/global/local
    /// configuration and `ssh -G` cannot open an askpass prompt. `HOME`,
    /// `PATH`, and `XDG_CONFIG_HOME` survive; `LC_ALL` is forced to `C`.
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        let (env, home) = git::discovery_env(pairs);
        Self {
            env,
            home,
            command_timeout_ms: DISCOVERY_COMMAND_TIMEOUT_MS,
            stdout_limit: SSH_G_STDOUT_LIMIT,
        }
    }

    /// Snapshot the daemon process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self::from_pairs(std::env::vars_os())
    }

    /// The home directory the filtered environment names.
    #[must_use]
    pub fn home(&self) -> Option<&Path> {
        self.home.as_deref()
    }

    /// The filtered environment.
    #[must_use]
    pub fn env(&self) -> &[(OsString, OsString)] {
        &self.env
    }

    /// The per-command deadline.
    #[must_use]
    pub fn command_timeout_ms(&self) -> u64 {
        self.command_timeout_ms
    }

    /// The per-command stdout ceiling.
    #[must_use]
    pub fn stdout_limit(&self) -> usize {
        self.stdout_limit
    }

    /// Lower the per-command deadline. Test seam for timeout coverage.
    #[doc(hidden)]
    #[must_use]
    pub fn with_command_timeout(mut self, ms: u64) -> Self {
        self.command_timeout_ms = ms;
        self
    }
}
