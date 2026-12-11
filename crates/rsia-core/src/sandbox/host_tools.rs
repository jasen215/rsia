//! Host tool discovery from the startup `PATH` (spec 243).
//!
//! The resolver is pure: it takes the `PATH` value it should search and never
//! consults a second, hard-coded candidate table. Daemon startup captures the
//! service-manager PATH once and hands it to `resolve`, so sandboxed sessions
//! see the same `gh` and `git` binaries the daemon was started with.

use std::ffi::OsStr;
use std::path::PathBuf;

use crate::command_profile::is_executable_file;

/// The host tools a session may inherit from the daemon's startup `PATH`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostTools {
    /// Absolute path to the `gh` executable, when one was found.
    pub gh: Option<PathBuf>,
    /// Absolute path to the `git` executable, when one was found.
    pub git: Option<PathBuf>,
}

impl HostTools {
    /// Resolves `gh` and `git` from `path`, returning the tools and the number
    /// of absolute `PATH` entries that were searched.
    ///
    /// Relative entries are ignored. The first matching entry wins and its
    /// joined path is returned verbatim, without canonicalization.
    pub fn resolve(path: Option<&OsStr>) -> (Self, usize) {
        let dirs: Vec<PathBuf> = path
            .map(|value| {
                std::env::split_paths(value)
                    .filter(|dir| dir.is_absolute())
                    .collect()
            })
            .unwrap_or_default();
        let gh = find(&dirs, "gh");
        let git = find(&dirs, "git");
        (Self { gh, git }, dirs.len())
    }

    /// Resolves the tools from this process's `PATH` environment variable.
    pub fn from_process_env() -> (Self, usize) {
        let path = std::env::var_os("PATH");
        Self::resolve(path.as_deref())
    }
}

/// Returns `dir.join(name)` for the first `dir`, in order, that holds an
/// executable `name`.
pub(crate) fn find(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

#[cfg(test)]
mod tests {
    use super::HostTools;
    use std::ffi::OsStr;
    use std::path::Path;

    /// Writes `#!/bin/sh\nexit 0\n` into `dir/name`, marking it executable on
    /// Unix so a test can build a searchable PATH entry.
    fn executable(dir: &Path, name: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn the_first_path_entry_with_an_executable_wins() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        executable(&first, "gh");
        executable(&second, "gh");
        let path = format!("{}:{}", first.display(), second.display());
        let (tools, entries) = HostTools::resolve(Some(OsStr::new(&path)));
        assert_eq!(tools.gh, Some(first.join("gh")));
        assert_eq!(entries, 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_or_non_executable_file_is_not_a_tool() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("gh")).unwrap();
        std::fs::write(root.path().join("git"), b"#!").unwrap();
        let (tools, _) = HostTools::resolve(Some(root.path().as_os_str()));
        assert_eq!(tools.gh, None);
        assert_eq!(tools.git, None);
    }

    #[test]
    fn a_relative_entry_and_a_missing_tool_yield_none() {
        let (tools, entries) = HostTools::resolve(Some(OsStr::new("relative:/nonexistent")));
        assert_eq!(tools.gh, None);
        assert_eq!(tools.git, None);
        assert_eq!(entries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_resolved_path_is_not_canonicalized() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("gh-real");
        executable(root.path(), "gh-real");
        symlink(&real, root.path().join("gh")).unwrap();
        let (tools, _) = HostTools::resolve(Some(root.path().as_os_str()));
        assert_eq!(tools.gh, Some(root.path().join("gh")));
    }
}
