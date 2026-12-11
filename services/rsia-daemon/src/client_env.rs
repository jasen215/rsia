//! Per-session client environment snapshots (spec 246).
//!
//! A session may carry the environment the creating client sampled: its
//! `PATH` and its SSH agent socket. The daemon stores one cleaned snapshot per
//! session so every turn can reproduce the client's view without trusting the
//! wire value each time. Cleaning and socket validation live in
//! `rsia_core::sandbox`; this module only decides what a session keeps, why
//! anything was dropped, and where the value came from.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rsia_core::sandbox::{SocketReject, sanitize_path, validate_ssh_auth_sock};
use rsia_extension::ClientEnv;
use rsia_protocol::{ClientEnvParams, SessionId};

use crate::sync::lock;

/// Why part (or all) of a client environment snapshot was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEnvDrop {
    /// The snapshot arrived over a transport that is not the local operator's.
    Transport,
    /// The socket was refused for the carried reason.
    Socket(SocketReject),
    /// The socket lives inside a workspace known to the daemon.
    WorkspacePath,
    /// A present `PATH` cleaned to nothing, so the daemon default applies.
    PathFallback,
}

impl ClientEnvDrop {
    /// The stable name of this drop reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ClientEnvDrop::Transport => "transport",
            ClientEnvDrop::Socket(reject) => reject.as_str(),
            ClientEnvDrop::WorkspacePath => "workspace",
            ClientEnvDrop::PathFallback => "path_fallback",
        }
    }
}

/// What a session keeps from one client environment snapshot and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedClientEnv {
    /// Whether the session's create request carried any environment at all.
    pub present: bool,
    /// The cleaned values the session will use.
    pub env: ClientEnv,
    /// The canonical target of the accepted socket, used for later checks.
    pub canonical_sock: Option<PathBuf>,
    /// Number of `PATH` entries kept.
    pub path_entries: usize,
    /// Number of `PATH` entries cleaning removed.
    pub path_dropped: usize,
    /// Whether `PATH` cleaning stopped at a budget.
    pub path_truncated: bool,
    /// Where the effective `PATH` came from: `client` or `fallback`.
    pub path_source: &'static str,
    /// Where the effective agent socket came from: `client`, `daemon`, or
    /// `missing`.
    pub agent_source: &'static str,
    /// Why parts of the snapshot were not used.
    pub dropped: Vec<ClientEnvDrop>,
}

/// Resolves one session's client environment snapshot.
///
/// An absent or empty snapshot keeps the daemon defaults. A snapshot from a
/// non-local transport is dropped whole. A present `PATH` is cleaned, falling
/// back to the daemon default when nothing survives. A present socket is
/// validated; only a container runtime's control socket is fatal, and every
/// other rejection falls back to the daemon agent.
///
/// # Errors
///
/// Returns [`ClientEnvDrop::Socket`] carrying
/// [`SocketReject::AgentForbiddenSocket`] when the client offers a container
/// runtime control socket as its agent socket.
pub fn resolve_client_env(
    params: Option<&ClientEnvParams>,
    local_operator: bool,
    daemon_has_agent: bool,
) -> Result<ResolvedClientEnv, ClientEnvDrop> {
    let mut resolved = ResolvedClientEnv {
        present: params.is_some_and(|p| p.path.is_some() || p.ssh_auth_sock.is_some()),
        env: ClientEnv::default(),
        canonical_sock: None,
        path_entries: 0,
        path_dropped: 0,
        path_truncated: false,
        path_source: "fallback",
        agent_source: if daemon_has_agent {
            "daemon"
        } else {
            "missing"
        },
        dropped: Vec::new(),
    };

    let Some(params) = params.filter(|p| p.path.is_some() || p.ssh_auth_sock.is_some()) else {
        return Ok(resolved);
    };

    if !local_operator {
        resolved.dropped.push(ClientEnvDrop::Transport);
        return Ok(resolved);
    }

    if let Some(raw) = &params.path {
        let cleaned = sanitize_path(raw);
        if cleaned.value.is_empty() {
            resolved.dropped.push(ClientEnvDrop::PathFallback);
        } else {
            resolved.env.path = Some(cleaned.value);
            resolved.path_entries = cleaned.entries;
            resolved.path_dropped = cleaned.dropped;
            resolved.path_truncated = cleaned.truncated;
            resolved.path_source = "client";
        }
    }

    if let Some(raw) = &params.ssh_auth_sock {
        match validate_ssh_auth_sock(raw) {
            Ok(accepted) => {
                // Keep the canonical target: a later retarget of the client's
                // symlink cannot redirect the relay to another socket.
                resolved.env.ssh_auth_sock = Some(accepted.canonical.clone());
                resolved.canonical_sock = Some(accepted.canonical);
                resolved.agent_source = "client";
            }
            Err(SocketReject::AgentForbiddenSocket) => {
                return Err(ClientEnvDrop::Socket(SocketReject::AgentForbiddenSocket));
            }
            Err(reject) => resolved.dropped.push(ClientEnvDrop::Socket(reject)),
        }
    }

    Ok(resolved)
}

/// Whether the canonical socket path lies inside any of `roots`.
///
/// Each root is canonicalized first. A root that cannot be canonicalized is
/// treated as containing the socket, so an unreadable workspace drops the
/// socket instead of admitting it.
#[must_use]
pub fn socket_inside_workspace(canonical: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        let Ok(root) = std::fs::canonicalize(root) else {
            return true;
        };
        rsia_storage::registry::path_within(&root, canonical)
    })
}

/// The per-session client environment snapshots.
///
/// One snapshot is stored per session and never overwritten: the first
/// `session.create` that carries an environment wins, matching the session's
/// own immutability.
#[derive(Debug, Default)]
pub struct ClientEnvStore {
    entries: Mutex<HashMap<SessionId, ClientEnv>>,
}

impl ClientEnvStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The store lock, recovered if a holder panicked.
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, ClientEnv>> {
        lock(&self.entries)
    }

    /// Stores `env` for `session` unless a snapshot is already present.
    pub fn set_if_absent(&self, session: SessionId, env: ClientEnv) {
        self.lock().entry(session).or_insert(env);
    }

    /// The snapshot stored for `session`, if any.
    #[must_use]
    pub fn get(&self, session: SessionId) -> Option<ClientEnv> {
        self.lock().get(&session).cloned()
    }

    /// Removes the snapshot stored for `session`.
    pub fn remove(&self, session: SessionId) {
        self.lock().remove(&session);
    }

    /// Whether no snapshot is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

#[cfg(test)]
mod client_env_tests {
    use super::{ClientEnvDrop, ClientEnvStore, resolve_client_env, socket_inside_workspace};
    use rsia_core::sandbox::SocketReject;
    use rsia_extension::ClientEnv;
    use rsia_protocol::{ClientEnvParams, SessionId};

    #[test]
    fn a_snapshot_is_stored_once_per_session_and_removed() {
        let store = ClientEnvStore::new();
        let session = SessionId::new();
        store.set_if_absent(
            session,
            ClientEnv {
                path: Some("/a".into()),
                ssh_auth_sock: None,
            },
        );
        store.set_if_absent(
            session,
            ClientEnv {
                path: Some("/b".into()),
                ssh_auth_sock: None,
            },
        );
        assert_eq!(
            store.get(session).expect("stored").path.as_deref(),
            Some("/a")
        );
        store.remove(session);
        assert!(store.get(session).is_none());
    }

    #[test]
    fn a_non_local_snapshot_is_dropped_whole() {
        let params = ClientEnvParams {
            path: Some("/client/bin".into()),
            ssh_auth_sock: Some("/tmp/agent.sock".into()),
        };
        let resolved = resolve_client_env(Some(&params), false, true).expect("resolved");
        assert!(resolved.env.path.is_none() && resolved.env.ssh_auth_sock.is_none());
        assert_eq!(
            (resolved.path_source, resolved.agent_source),
            ("fallback", "daemon")
        );
        assert_eq!(resolved.dropped, vec![ClientEnvDrop::Transport]);
    }

    #[test]
    fn a_clean_path_is_kept_and_an_invalid_socket_falls_back() {
        let params = ClientEnvParams {
            path: Some("relative:/client/bin:/client/bin".into()),
            ssh_auth_sock: Some("relative.sock".into()),
        };
        let resolved = resolve_client_env(Some(&params), true, false).expect("resolved");
        assert_eq!(resolved.env.path.as_deref(), Some("/client/bin"));
        assert_eq!((resolved.path_entries, resolved.path_source), (1, "client"));
        assert!(resolved.env.ssh_auth_sock.is_none());
        assert_eq!(resolved.agent_source, "missing");
        assert_eq!(
            resolved.dropped,
            vec![ClientEnvDrop::Socket(SocketReject::NotAbsolute)]
        );
    }

    #[test]
    fn a_docker_socket_is_the_only_parse_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let docker = dir.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&docker).expect("bind");
        let params = ClientEnvParams {
            path: None,
            ssh_auth_sock: Some(docker.to_string_lossy().into_owned()),
        };
        assert_eq!(
            resolve_client_env(Some(&params), true, false),
            Err(ClientEnvDrop::Socket(SocketReject::AgentForbiddenSocket))
        );
    }

    #[test]
    fn a_symlinked_socket_is_stored_by_canonical_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&target).expect("bind");
        let link = dir.path().join("agent.sock");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let canonical = std::fs::canonicalize(&target).expect("canonical");
        let params = ClientEnvParams {
            path: None,
            ssh_auth_sock: Some(link.to_string_lossy().into_owned()),
        };
        let resolved = resolve_client_env(Some(&params), true, false).expect("resolved");
        assert_eq!(
            resolved.env.ssh_auth_sock.as_deref(),
            Some(canonical.as_path())
        );
    }

    #[test]
    fn a_workspace_socket_is_detected_by_canonical_path() {
        let root = tempfile::tempdir().expect("tempdir");
        let inside = root.path().join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&inside).expect("bind");
        let canonical = std::fs::canonicalize(&inside).expect("canonical");
        assert!(socket_inside_workspace(
            &canonical,
            &[root.path().to_path_buf()]
        ));
        let outside = tempfile::tempdir().expect("tempdir");
        assert!(!socket_inside_workspace(
            &canonical,
            &[outside.path().to_path_buf()]
        ));
        assert!(socket_inside_workspace(
            &canonical,
            &[root.path().join("gone")]
        ));
    }
}
