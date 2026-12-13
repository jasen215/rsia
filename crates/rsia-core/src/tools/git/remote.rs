//! Unified configured and discovered Git remote targets (spec 264).
//!
//! A `[git.remotes.<id>]` entry and a repository remote discovered at turn
//! build both become a [`HostGitRemote`]. The tools select one endpoint per
//! direction, so an explicit display URL and a discovered fetch/push URL pair
//! are handled without a second remote model.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use crate::host_ssh::{discovered_git_ssh_command, git_ssh_command};

/// The deadline assumed for a discovered remote, in milliseconds.
///
/// A discovered remote has no operator profile that pins a timeout; the tool
/// ceiling is the only stable bound. The per-call context budget may lower it.
pub const DISCOVERED_TIMEOUT_MS: u64 = 600_000;

/// Which direction of a Git remote an operation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitDirection {
    /// The fetch URL.
    Fetch,
    /// The push URL.
    Push,
}

/// Where one remote target came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSource {
    /// A `[git.remotes.<id>]` table.
    Configured,
    /// A repository remote resolved through `git remote get-url` and `ssh -G`.
    Discovered,
}

impl RemoteSource {
    /// The stable audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Discovered => "git-remote+ssh-g",
        }
    }
}

/// One discovered OpenSSH effective destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshDestination {
    /// The alias exactly as it appeared in the Git URL.
    pub alias: String,
    /// The effective host OpenSSH will connect to.
    pub hostname: String,
    /// The effective login user from `ssh -G`.
    pub user: String,
    /// The effective port from `ssh -G`.
    pub port: u16,
    /// SHA-256 of `"ssh-g-v1\0" || ssh -G stdout`, lowercase hex.
    pub config_hash: String,
    /// The HOME the alias was resolved with; execution sets the same HOME.
    pub home: PathBuf,
}

/// The identity material for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitDestination {
    /// An explicit `[ssh.hosts.<id>]` profile.
    Profile(ResolvedSshHost),
    /// The operator's effective OpenSSH destination.
    Effective(SshDestination),
}

/// One direction of a remote after explicit resolution or discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitEndpoint {
    /// The effective URL Git receives.
    pub url: GitUrl,
    /// How the SSH destination is resolved.
    pub destination: GitDestination,
}

impl GitEndpoint {
    /// The operation deadline for this endpoint.
    ///
    /// An explicit endpoint keeps its profile bound; a discovered endpoint has
    /// no operator profile and uses [`DISCOVERED_TIMEOUT_MS`].
    #[must_use]
    pub fn timeout_ms(&self) -> u64 {
        match &self.destination {
            GitDestination::Profile(profile) => profile.timeout_ms,
            GitDestination::Effective(_) => DISCOVERED_TIMEOUT_MS,
        }
    }

    /// Validate the credential files an explicit endpoint names.
    ///
    /// A discovered endpoint has no RSIA-owned file list: OpenSSH reads and
    /// validates its own configuration, identities, and known-hosts files.
    ///
    /// # Errors
    ///
    /// Returns the profile error text for a missing file or a file inside a
    /// writable root.
    pub fn validate_credentials(&self, write_roots: &[PathBuf]) -> Result<(), String> {
        match &self.destination {
            GitDestination::Profile(profile) => {
                profile
                    .validate_files()
                    .map_err(|error| error.to_string())?;
                profile
                    .validate_outside(write_roots)
                    .map_err(|error| error.to_string())
            }
            GitDestination::Effective(_) => Ok(()),
        }
    }

    /// The HOME the actual Git SSH process must see.
    ///
    /// The explicit path keeps the isolated temporary home. The discovered
    /// path must use the same home `ssh -G` resolved with, so OpenSSH reads the
    /// operator's configured identities and known-hosts files.
    #[must_use]
    pub fn execution_home<'a>(&'a self, tmp: &'a Path) -> &'a Path {
        match &self.destination {
            GitDestination::Profile(_) => tmp,
            GitDestination::Effective(destination) => destination.home.as_path(),
        }
    }

    /// The discovered destination facts, when this endpoint was discovered.
    #[must_use]
    pub fn discovery_facts(&self) -> Option<&SshDestination> {
        match &self.destination {
            GitDestination::Profile(_) => None,
            GitDestination::Effective(destination) => Some(destination),
        }
    }

    /// The profile id, or the discovered alias.
    #[must_use]
    pub fn ssh_host_label(&self) -> &str {
        match &self.destination {
            GitDestination::Profile(profile) => &profile.id,
            GitDestination::Effective(destination) => &destination.alias,
        }
    }

    /// The fixed `GIT_SSH_COMMAND` string for this endpoint.
    ///
    /// An explicit endpoint keeps the 259 profile command. A discovered
    /// endpoint lets OpenSSH read its normal configuration and only adds the
    /// safety floor. Git appends the destination, user, port, and remote
    /// command itself.
    #[must_use]
    pub fn ssh_command(&self, ssh: &Path) -> Option<String> {
        match &self.destination {
            GitDestination::Profile(profile) => git_ssh_command(ssh, profile),
            GitDestination::Effective(_) => discovered_git_ssh_command(ssh),
        }
    }
}

/// Why one direction of a remote cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefusal {
    /// The stable error code.
    pub code: &'static str,
    /// A secret-free explanation.
    pub message: String,
}

/// One direction as either usable or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointState {
    /// The direction has a usable endpoint.
    Ready(GitEndpoint),
    /// The direction is refused with this reason.
    Refused(RemoteRefusal),
}

/// A remote from `[git.remotes]` or from repository discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostGitRemote {
    /// The remote id.
    pub id: String,
    /// Where the remote came from.
    pub source: RemoteSource,
    /// The fetch endpoint.
    pub fetch: EndpointState,
    /// The push endpoint.
    pub push: EndpointState,
}

impl HostGitRemote {
    /// Turn one validated `[git.remotes.<id>]` entry into the unified model.
    ///
    /// An explicit entry has one URL, so both directions share the same
    /// endpoint.
    #[must_use]
    pub fn configured(remote: ResolvedGitRemote) -> Self {
        let endpoint = GitEndpoint {
            url: remote.url,
            destination: GitDestination::Profile(remote.ssh_host),
        };
        Self {
            id: remote.id,
            source: RemoteSource::Configured,
            fetch: EndpointState::Ready(endpoint.clone()),
            push: EndpointState::Ready(endpoint),
        }
    }

    /// Build a discovered remote from its two independently resolved
    /// directions.
    #[must_use]
    pub fn discovered(id: String, fetch: EndpointState, push: EndpointState) -> Self {
        Self {
            id,
            source: RemoteSource::Discovered,
            fetch,
            push,
        }
    }

    /// The endpoint one operation uses.
    ///
    /// # Errors
    ///
    /// Returns the refusal for a direction discovery could not resolve.
    pub fn endpoint(&self, direction: GitDirection) -> Result<&GitEndpoint, &RemoteRefusal> {
        let state = match direction {
            GitDirection::Fetch => &self.fetch,
            GitDirection::Push => &self.push,
        };
        match state {
            EndpointState::Ready(endpoint) => Ok(endpoint),
            EndpointState::Refused(refusal) => Err(refusal),
        }
    }

    /// Whether discovery produced this remote.
    #[must_use]
    pub fn is_discovered(&self) -> bool {
        self.source == RemoteSource::Discovered
    }
}

/// Merge discovered remotes with explicit configuration.
///
/// An explicit entry always wins over a discovered entry with the same id.
#[must_use]
pub fn merge_remotes(
    configured: BTreeMap<String, ResolvedGitRemote>,
    discovered: BTreeMap<String, HostGitRemote>,
) -> BTreeMap<String, HostGitRemote> {
    let mut merged = discovered;
    for (id, remote) in configured {
        merged.insert(id, HostGitRemote::configured(remote));
    }
    merged
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::{
        DISCOVERED_TIMEOUT_MS, EndpointState, GitDestination, GitDirection, GitEndpoint,
        HostGitRemote, RemoteRefusal, RemoteSource, SshDestination, merge_remotes,
    };
    use crate::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};

    fn explicit_remote(id: &str) -> ResolvedGitRemote {
        ResolvedGitRemote {
            id: id.into(),
            url: GitUrl {
                text: "git@github.com:owner/repo.git".into(),
                host: "github.com".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            ssh_host: ResolvedSshHost {
                id: "github".into(),
                address: "github.com".into(),
                user: "git".into(),
                port: 22,
                identity_file: PathBuf::from("/missing/id_ed25519"),
                known_hosts: PathBuf::from("/missing/known_hosts"),
                timeout_ms: 30_000,
            },
        }
    }

    fn discovered_endpoint(url: &str) -> GitEndpoint {
        GitEndpoint {
            url: GitUrl {
                text: url.into(),
                host: "alias".into(),
                port: 22,
                user: "git".into(),
                path: url.into(),
            },
            destination: GitDestination::Effective(SshDestination {
                alias: "alias".into(),
                hostname: "github.com".into(),
                user: "git".into(),
                port: 22,
                config_hash: "03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064"
                    .into(),
                home: PathBuf::from("/home/operator"),
            }),
        }
    }

    #[test]
    fn a_configured_remote_exposes_the_same_endpoint_for_fetch_and_push() {
        let remote = HostGitRemote::configured(explicit_remote("origin"));
        let fetch = remote.endpoint(GitDirection::Fetch).unwrap();
        let push = remote.endpoint(GitDirection::Push).unwrap();
        assert_eq!(fetch, push);
        assert_eq!(fetch.url.text, "git@github.com:owner/repo.git");
        assert_eq!(remote.source, RemoteSource::Configured);
        assert!(fetch.discovery_facts().is_none());
    }

    #[test]
    fn a_discovered_remote_exposes_separate_fetch_and_push_endpoints() {
        let remote = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Ready(discovered_endpoint("fetch-url")),
            EndpointState::Ready(discovered_endpoint("push-url")),
        );
        assert_eq!(
            remote.endpoint(GitDirection::Fetch).unwrap().url.text,
            "fetch-url"
        );
        assert_eq!(
            remote.endpoint(GitDirection::Push).unwrap().url.text,
            "push-url"
        );
        assert_eq!(remote.source, RemoteSource::Discovered);
    }

    #[test]
    fn a_refused_direction_reports_its_code() {
        let remote = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Refused(RemoteRefusal {
                code: "unsupported",
                message: "https is not a host SSH URL".into(),
            }),
            EndpointState::Refused(RemoteRefusal {
                code: "git_not_configured",
                message: "git remote get-url failed".into(),
            }),
        );
        assert_eq!(
            remote.endpoint(GitDirection::Fetch).unwrap_err().code,
            "unsupported"
        );
        assert_eq!(
            remote.endpoint(GitDirection::Push).unwrap_err().code,
            "git_not_configured"
        );
    }

    #[test]
    fn merge_remotes_prefers_the_configured_remote() {
        let configured = BTreeMap::from([("origin".into(), explicit_remote("origin"))]);
        let discovered = BTreeMap::from([(
            "origin".into(),
            HostGitRemote::discovered(
                "origin".into(),
                EndpointState::Refused(RemoteRefusal {
                    code: "unsupported",
                    message: "https".into(),
                }),
                EndpointState::Refused(RemoteRefusal {
                    code: "unsupported",
                    message: "https".into(),
                }),
            ),
        )]);
        let merged = merge_remotes(configured, discovered);
        assert_eq!(merged["origin"].source, RemoteSource::Configured);
        assert!(merged["origin"].endpoint(GitDirection::Fetch).is_ok());
    }

    #[test]
    fn the_endpoint_timeout_and_home_follow_the_source() {
        let configured = HostGitRemote::configured(explicit_remote("origin"));
        let endpoint = configured.endpoint(GitDirection::Fetch).unwrap();
        assert_eq!(endpoint.timeout_ms(), 30_000);
        assert_eq!(
            endpoint.execution_home(Path::new("/tmp/turn")),
            Path::new("/tmp/turn")
        );

        let discovered = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
        );
        let endpoint = discovered.endpoint(GitDirection::Fetch).unwrap();
        assert_eq!(endpoint.timeout_ms(), DISCOVERED_TIMEOUT_MS);
        assert_eq!(
            endpoint.execution_home(Path::new("/tmp/turn")),
            Path::new("/home/operator")
        );
    }

    #[test]
    fn a_configured_endpoint_validates_its_profile_files() {
        let remote = HostGitRemote::configured(explicit_remote("origin"));
        let endpoint = remote.endpoint(GitDirection::Fetch).unwrap();
        let error = endpoint
            .validate_credentials(&[PathBuf::from("/workspace")])
            .unwrap_err();
        assert!(error.contains("identity"), "{error}");

        let discovered = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
        );
        assert!(
            discovered
                .endpoint(GitDirection::Fetch)
                .unwrap()
                .validate_credentials(&[PathBuf::from("/workspace")])
                .is_ok()
        );
    }

    #[test]
    fn a_discovered_endpoint_uses_the_discovered_command_and_a_profile_endpoint_the_profile_command()
     {
        let discovered = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
            EndpointState::Ready(discovered_endpoint("git@alias:owner/repo.git")),
        );
        let command = discovered
            .endpoint(GitDirection::Fetch)
            .unwrap()
            .ssh_command(Path::new("/usr/bin/ssh"))
            .unwrap();
        assert!(command.contains("BatchMode=yes"), "{command}");
        assert!(!command.contains("UserKnownHostsFile"), "{command}");

        let configured = HostGitRemote::configured(explicit_remote("origin"));
        let command = configured
            .endpoint(GitDirection::Fetch)
            .unwrap()
            .ssh_command(Path::new("/usr/bin/ssh"))
            .unwrap();
        assert!(command.contains("-F /dev/null"), "{command}");
        assert!(
            command.contains("UserKnownHostsFile=/missing/known_hosts"),
            "{command}"
        );
    }
}
