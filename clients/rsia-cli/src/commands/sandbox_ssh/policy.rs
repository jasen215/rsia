//! The process-boundary policy shared with `rsia_core::sandbox::ssh_agent`.
//!
//! The CLI and the core crate meet only at the process boundary, so core owns
//! the wrapper and resolver behavior and this module carries the CLI's copy of
//! the wire literals and path rules. The per-side frozen tests pin each copy;
//! the `sandbox_bare_ssh` e2e catches functional drift. The `__sandbox-connect`
//! literal is reused from `commands::sandbox_connect`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

// The CLI's copy of the core wire contract. Each side pins its own values; the
// `sandbox_bare_ssh` e2e catches functional drift.

/// The private `known_hosts` copy name inside the execution's private home.
pub(crate) const KNOWN_HOSTS_NAME: &str = "known_hosts";

/// The relay socket name inside the execution's private home.
pub(crate) const SOCKET_NAME: &str = ".a";

/// The execution-private directory that holds the `ssh` wrapper.
pub(crate) const WRAPPER_DIR: &str = ".rsia/bin";

/// The `ssh` wrapper's file name.
const WRAPPER_NAME: &str = "ssh";

/// The longest helper path the SSH command accepts.
const HELPER_PATH_MAX: usize = 1024;

/// The absolute `ssh` paths to prefer over `PATH`, in order.
const SSH_CANDIDATES: &[&str] = &[
    "/usr/bin/ssh",
    "/opt/homebrew/bin/ssh",
    "/usr/local/bin/ssh",
];

/// Whether `helper` can be embedded in the SSH config without quoting.
pub(crate) fn path_is_embeddable(helper: &Path) -> bool {
    let Some(text) = helper.to_str() else {
        return false;
    };
    helper.is_absolute()
        && text.len() <= HELPER_PATH_MAX
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'+' | b'-')
        })
}

/// Resolve the real `ssh`, preferring the fixed absolute candidates over
/// `PATH` and skipping the execution's own wrapper directory.
pub(crate) fn resolve_ssh(path: Option<&OsStr>, skip_dir: Option<&Path>) -> Option<PathBuf> {
    resolve_ssh_with(
        SSH_CANDIDATES.iter().copied().map(Path::new),
        path,
        skip_dir,
    )
}

fn resolve_ssh_with<'a>(
    candidates: impl IntoIterator<Item = &'a Path>,
    path: Option<&OsStr>,
    skip_dir: Option<&Path>,
) -> Option<PathBuf> {
    for candidate in candidates {
        if is_executable_file(candidate) {
            return Some(candidate.to_path_buf());
        }
    }
    for entry in std::env::split_paths(path?) {
        if !entry.is_absolute() || skip_dir.is_some_and(|skip| skip == entry) {
            continue;
        }
        let candidate = entry.join(WRAPPER_NAME);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The literals `rsia_core::sandbox::ssh_agent` also pins.
#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::{
        KNOWN_HOSTS_NAME, SOCKET_NAME, WRAPPER_DIR, WRAPPER_NAME, path_is_embeddable,
        resolve_ssh_with,
    };

    fn executable(path: &Path) {
        std::fs::write(path, b"#!/bin/sh\n").expect("write the executable");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod the executable");
    }

    #[test]
    fn the_core_visible_identifiers_are_frozen() {
        assert_eq!(KNOWN_HOSTS_NAME, "known_hosts");
        assert_eq!(SOCKET_NAME, ".a");
        assert_eq!(WRAPPER_DIR, ".rsia/bin");
        assert_eq!(WRAPPER_NAME, "ssh");
        assert_eq!(
            super::SSH_CANDIDATES,
            &[
                "/usr/bin/ssh",
                "/opt/homebrew/bin/ssh",
                "/usr/local/bin/ssh"
            ][..]
        );
    }

    #[test]
    fn an_unusable_helper_path_is_refused() {
        assert!(path_is_embeddable(Path::new("/opt/rsia")));
        assert!(!path_is_embeddable(Path::new("rsia")));
        assert!(!path_is_embeddable(Path::new("/opt/my rsia")));
        assert!(!path_is_embeddable(Path::new(&format!(
            "/{}",
            "a".repeat(super::HELPER_PATH_MAX)
        ))));
    }

    #[test]
    fn a_fixed_candidate_wins_over_path() {
        let candidates = tempfile::tempdir().expect("candidate directory");
        let on_path = tempfile::tempdir().expect("path directory");
        let candidate = candidates.path().join("ssh");
        executable(&candidate);
        executable(&on_path.path().join("ssh"));
        let path = std::ffi::OsString::from(format!("{}:", on_path.path().display()));
        assert_eq!(
            resolve_ssh_with(
                std::iter::once(candidate.as_path()),
                Some(path.as_os_str()),
                None
            ),
            Some(candidate)
        );
    }

    #[test]
    fn the_wrapper_directory_is_skipped_when_resolving_the_real_ssh() {
        let wrapper = tempfile::tempdir().expect("wrapper directory");
        let real = tempfile::tempdir().expect("real directory");
        let wrapper_ssh = wrapper.path().join("ssh");
        let real_ssh = real.path().join("ssh");
        executable(&wrapper_ssh);
        executable(&real_ssh);
        let path = std::ffi::OsString::from(format!(
            "{}:{}",
            wrapper.path().display(),
            real.path().display()
        ));
        assert_eq!(
            resolve_ssh_with(
                std::iter::empty::<&Path>(),
                Some(path.as_os_str()),
                Some(wrapper.path())
            ),
            Some(real_ssh)
        );
    }

    #[test]
    fn a_missing_real_ssh_is_none() {
        let empty = tempfile::tempdir().expect("empty directory");
        let path = std::ffi::OsString::from(empty.path().as_os_str());
        assert_eq!(
            resolve_ssh_with(std::iter::empty::<&Path>(), Some(path.as_os_str()), None),
            None
        );
    }
}
