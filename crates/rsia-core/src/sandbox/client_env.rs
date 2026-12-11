//! Cleaning for a client-supplied session environment snapshot.
//!
//! A session forwards the client's `PATH` so a sandboxed child can find the
//! same tools the interactive shell would. The value is untrusted: it is a
//! plain string chosen by whoever created the session, so it is rebuilt from a
//! fixed budget instead of being handed to the child verbatim.
//!
//! The same snapshot carries the client's `SSH_AUTH_SOCK`. Before the daemon
//! relays it, the path must be an absolute, owner-only Unix socket that is not
//! a container runtime's control socket.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Maximum number of entries kept from a client-supplied session `PATH`.
pub const PATH_MAX_ENTRIES: usize = 64;

/// Maximum byte length of the cleaned session `PATH` value.
pub const PATH_MAX_BYTES: usize = 16 * 1024;

/// A cleaned session `PATH` and what cleaning removed from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPath {
    /// The joined entries that survived, in their original order.
    pub value: String,
    /// Number of entries in `value`.
    pub entries: usize,
    /// Entries rejected as empty, relative, control-bearing, too long, or
    /// duplicated.
    pub dropped: usize,
    /// Whether cleaning stopped at a budget before consuming every entry.
    pub truncated: bool,
}

/// Cleans `raw` with the fixed session `PATH` budget.
pub fn sanitize_path(raw: &str) -> SanitizedPath {
    sanitize_path_with_limits(raw, PATH_MAX_ENTRIES, PATH_MAX_BYTES)
}

/// Cleans `raw`, keeping at most `max_entries` entries within `max_bytes`.
///
/// Entries are considered in their original order. An entry is dropped when it
/// is empty, relative, contains a control character, is longer than
/// `max_bytes`, or duplicates an entry already kept. Cleaning stops, setting
/// `truncated`, once `max_entries` entries are kept or the next entry would
/// push the joined value past `max_bytes`.
pub fn sanitize_path_with_limits(raw: &str, max_entries: usize, max_bytes: usize) -> SanitizedPath {
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut dropped = 0usize;
    let mut used = 0usize;
    let mut truncated = false;

    for entry in std::env::split_paths(raw) {
        if entry.as_os_str().is_empty()
            || !entry.is_absolute()
            || entry.to_string_lossy().chars().any(char::is_control)
            || entry.as_os_str().len() > max_bytes
        {
            dropped += 1;
            continue;
        }
        if seen.contains(&entry) {
            dropped += 1;
            continue;
        }
        let separator = usize::from(!kept.is_empty());
        let cost = entry.as_os_str().len() + separator;
        if kept.len() == max_entries || used + cost > max_bytes {
            truncated = true;
            break;
        }
        used += cost;
        seen.insert(entry.clone());
        kept.push(entry);
    }

    let value = std::env::join_paths(&kept)
        .ok()
        .and_then(|joined| joined.into_string().ok())
        .unwrap_or_default();
    SanitizedPath {
        value,
        entries: kept.len(),
        dropped,
        truncated,
    }
}

/// Socket basenames a session may never forward as its agent socket.
pub const FORBIDDEN_SOCKET_NAMES: &[&str] = &["docker.sock", "podman.sock"];

/// A client-supplied SSH agent socket that passed static validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidSocket {
    /// The path exactly as the client supplied it.
    pub path: PathBuf,
    /// The canonical target that was inspected.
    pub canonical: PathBuf,
}

/// Why a client-supplied SSH agent socket was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketReject {
    /// The path is not absolute.
    NotAbsolute,
    /// The path does not fit the Unix socket address bound.
    PathTooLong,
    /// The path names a container runtime's control socket.
    AgentForbiddenSocket,
    /// The path is not an existing Unix socket.
    NotSocket,
    /// The socket is owned by another user.
    ForeignOwner,
    /// The path could not be canonicalized.
    Unresolvable,
}

impl SocketReject {
    /// The stable wire name of this refusal.
    pub const fn as_str(self) -> &'static str {
        match self {
            SocketReject::NotAbsolute => "not_absolute",
            SocketReject::PathTooLong => "path_too_long",
            SocketReject::AgentForbiddenSocket => "agent_forbidden_socket",
            SocketReject::NotSocket => "not_socket",
            SocketReject::ForeignOwner => "foreign_owner",
            SocketReject::Unresolvable => "unresolvable",
        }
    }
}

/// Statically validates the client's `SSH_AUTH_SOCK` before the daemon relays
/// it.
///
/// Rejections are checked in this order: not absolute, too long for a Unix
/// socket address, unresolvable, a forbidden control socket, not a socket, and
/// finally a foreign owner. The owner check is a static snapshot only; the
/// relay re-checks the peer uid when the socket is used.
pub fn validate_ssh_auth_sock(raw: &str) -> Result<ValidSocket, SocketReject> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(SocketReject::NotAbsolute);
    }
    if !super::socket::path_fits(&path) {
        return Err(SocketReject::PathTooLong);
    }
    let canonical = std::fs::canonicalize(&path).map_err(|_| SocketReject::Unresolvable)?;
    if is_forbidden_socket_name(&path) || is_forbidden_socket_name(&canonical) {
        return Err(SocketReject::AgentForbiddenSocket);
    }
    let metadata = std::fs::metadata(&canonical).map_err(|_| SocketReject::NotSocket)?;
    if !metadata_is_socket(&metadata) {
        return Err(SocketReject::NotSocket);
    }
    if !socket_metadata_is_owned_by(&metadata, super::ssh_agent::current_uid()) {
        return Err(SocketReject::ForeignOwner);
    }
    Ok(ValidSocket { path, canonical })
}

/// Whether `path`'s final component names a container runtime control socket.
pub(crate) fn is_forbidden_socket_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| FORBIDDEN_SOCKET_NAMES.contains(&name))
}

/// Whether `metadata` describes a Unix socket.
#[cfg(unix)]
pub(crate) fn metadata_is_socket(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    metadata.file_type().is_socket()
}

/// Whether `metadata` describes a Unix socket.
#[cfg(not(unix))]
pub(crate) fn metadata_is_socket(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Whether `metadata` is owned by `uid`.
///
/// Without Unix ownership information this reports `false`, so a caller that
/// requires an owned socket refuses it.
#[cfg(unix)]
#[must_use]
pub fn socket_metadata_is_owned_by(metadata: &std::fs::Metadata, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    metadata.uid() == uid
}

/// Whether `metadata` is owned by `uid`.
///
/// Without Unix ownership information this reports `false`, so a caller that
/// requires an owned socket refuses it.
#[cfg(not(unix))]
#[must_use]
pub fn socket_metadata_is_owned_by(_metadata: &std::fs::Metadata, _uid: u32) -> bool {
    false
}

#[cfg(test)]
mod sanitize_path_tests {
    use super::{PATH_MAX_BYTES, PATH_MAX_ENTRIES, sanitize_path};

    #[test]
    fn clean_path_keeps_absolute_entries_in_order_and_drops_bad_ones() {
        let cleaned =
            sanitize_path("/opt/homebrew/bin:relative:/usr/bin:/bad\nentry:/opt/homebrew/bin:");
        assert_eq!(cleaned.value, "/opt/homebrew/bin:/usr/bin");
        // relative, control-char, duplicate, trailing empty
        assert_eq!(
            (cleaned.entries, cleaned.dropped, cleaned.truncated),
            (2, 4, false)
        );
    }

    #[test]
    fn clean_path_stops_at_64_entries() {
        let raw = (0..65)
            .map(|i| format!("/e{i}"))
            .collect::<Vec<_>>()
            .join(":");
        let cleaned = sanitize_path(&raw);
        assert_eq!(cleaned.entries, PATH_MAX_ENTRIES);
        assert!(cleaned.truncated && cleaned.value.ends_with("/e63"));
    }

    #[test]
    fn clean_path_stops_before_the_16_kib_budget() {
        let raw = (0..5)
            .map(|i| format!("/{}", format!("{i}").repeat(4096)))
            .collect::<Vec<_>>()
            .join(":");
        let cleaned = sanitize_path(&raw);
        assert!(
            cleaned.value.len() <= PATH_MAX_BYTES && cleaned.truncated && !cleaned.value.is_empty()
        );
    }

    #[test]
    fn an_all_invalid_path_cleans_to_empty() {
        let cleaned = sanitize_path("relative::also-relative");
        assert!(cleaned.value.is_empty() && cleaned.entries == 0 && !cleaned.truncated);
    }
}

#[cfg(all(test, unix))]
mod validate_ssh_auth_sock_tests {
    use super::{SocketReject, socket_metadata_is_owned_by, validate_ssh_auth_sock};

    #[test]
    fn a_valid_agent_socket_is_accepted_with_its_canonical_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let accepted = validate_ssh_auth_sock(path.to_str().unwrap()).unwrap();
        assert_eq!(accepted.path, path);
        assert!(accepted.canonical.ends_with("agent.sock"));
    }

    #[test]
    fn a_relative_or_over_long_socket_is_rejected() {
        assert_eq!(
            validate_ssh_auth_sock("agent.sock"),
            Err(SocketReject::NotAbsolute)
        );
        assert_eq!(
            validate_ssh_auth_sock(&format!("/{}", "a".repeat(110))),
            Err(SocketReject::PathTooLong)
        );
    }

    #[test]
    fn a_regular_file_is_not_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(
            validate_ssh_auth_sock(path.to_str().unwrap()),
            Err(SocketReject::NotSocket)
        );
    }

    #[test]
    fn docker_and_podman_sockets_are_forbidden_even_through_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let docker = dir.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&docker).unwrap();
        assert_eq!(
            validate_ssh_auth_sock(docker.to_str().unwrap()),
            Err(SocketReject::AgentForbiddenSocket)
        );
        let link = dir.path().join("agent.sock");
        std::os::unix::fs::symlink(&docker, &link).unwrap();
        assert_eq!(
            validate_ssh_auth_sock(link.to_str().unwrap()),
            Err(SocketReject::AgentForbiddenSocket)
        );
    }

    #[test]
    fn every_rejection_reason_has_its_stable_wire_name() {
        assert_eq!(SocketReject::NotAbsolute.as_str(), "not_absolute");
        assert_eq!(SocketReject::PathTooLong.as_str(), "path_too_long");
        assert_eq!(
            SocketReject::AgentForbiddenSocket.as_str(),
            "agent_forbidden_socket"
        );
        assert_eq!(SocketReject::NotSocket.as_str(), "not_socket");
        assert_eq!(SocketReject::ForeignOwner.as_str(), "foreign_owner");
        assert_eq!(SocketReject::Unresolvable.as_str(), "unresolvable");
    }

    #[test]
    fn the_owner_predicate_rejects_a_foreign_uid() {
        let dir = tempfile::tempdir().unwrap();
        let metadata = std::fs::metadata(dir.path()).unwrap();
        let ours = rustix::process::geteuid().as_raw();
        assert!(socket_metadata_is_owned_by(&metadata, ours));
        assert!(!socket_metadata_is_owned_by(
            &metadata,
            ours.wrapping_add(1)
        ));
    }
}
