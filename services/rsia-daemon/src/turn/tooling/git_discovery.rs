//! Per-turn discovery of repository Git remotes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rsia_core::config::{ConfigError, DeploymentConfig};
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::tools::git::{
    DiscoveryOptions, HostGitRemote, discover_remotes, host_git, merge_remotes,
};
use rsia_extension::ClientEnv;

/// Merge explicit `[git.remotes]` entries over the repository's discovered ones.
pub(super) async fn merged_remotes(
    deployment: &DeploymentConfig,
    client_env: Option<&ClientEnv>,
    cwd: &Path,
) -> Result<BTreeMap<String, HostGitRemote>, ConfigError> {
    let configured = deployment.git_remotes()?;
    let skip: BTreeSet<String> = configured.keys().cloned().collect();
    let options = DiscoveryOptions::from_process();
    let git = host_git(client_env);
    let ssh = resolve_ssh();
    let discovered = discover_remotes(git.as_deref(), ssh.as_deref(), cwd, &skip, &options).await;
    Ok(merge_remotes(configured, discovered))
}
