//! Path resolution for the single data root.
//!
//! Resolution order is `--root`, then `RSIA_HOME`, then the platform default.
//! Both the root and the socket override are expanded, made absolute, and
//! normalized before any directory is touched.

use std::path::{Component, Path, PathBuf};

use super::{DataPaths, LayoutError, Overrides, Platform, PlatformEnv};

/// Resolve the data paths from the current process environment.
pub fn resolve(overrides: &Overrides) -> Result<DataPaths, LayoutError> {
    resolve_with(overrides, &PlatformEnv::from_process())
}

/// Resolve the data paths from an explicit environment.
pub fn resolve_with(overrides: &Overrides, env: &PlatformEnv) -> Result<DataPaths, LayoutError> {
    let raw_root = match (&overrides.root, &env.rsia_home) {
        (Some(root), _) => root.clone(),
        (None, Some(root)) => root.clone(),
        (None, None) => default_root(env)?,
    };
    let root = normalize(&raw_root, env)?;
    let raw_socket = match &overrides.socket {
        Some(socket) => socket.clone(),
        None => root.join("run").join("rsia.sock"),
    };
    let socket = normalize(&raw_socket, env)?;
    Ok(DataPaths::at(root, socket))
}

/// The platform default root, before normalization.
fn default_root(env: &PlatformEnv) -> Result<PathBuf, LayoutError> {
    match env.platform {
        Platform::Unix => Ok(env
            .home
            .as_ref()
            .ok_or(LayoutError::NoBaseDirectory)?
            .join(".rsia")),
        Platform::Windows => Ok(env
            .local_app_data
            .as_ref()
            .ok_or(LayoutError::NoBaseDirectory)?
            .join("rsia")),
    }
}

/// Expand `~`, require an absolute path, and drop `.` and empty components.
fn normalize(raw: &Path, env: &PlatformEnv) -> Result<PathBuf, LayoutError> {
    let expanded = match raw.strip_prefix("~") {
        Ok(rest) => env
            .home
            .as_ref()
            .ok_or(LayoutError::NoBaseDirectory)?
            .join(rest),
        Err(_) => raw.to_path_buf(),
    };
    if !is_absolute(env.platform, &expanded) {
        return Err(LayoutError::RelativePath {
            path: raw.to_path_buf(),
        });
    }
    let mut normalized = PathBuf::new();
    for component in expanded.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(LayoutError::ParentEscape {
                    path: raw.to_path_buf(),
                });
            }
            other => normalized.push(other),
        }
    }
    Ok(normalized)
}

/// Whether `path` is absolute under `platform`'s rules.
///
/// `Path::is_absolute` only knows the host platform's rules, so when the
/// injected environment claims Windows on a Unix host a drive-letter prefix is
/// accepted as well. This keeps the Windows rules testable on every CI host.
fn is_absolute(platform: Platform, path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    if platform != Platform::Windows {
        return false;
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{LayoutError, Overrides, Platform, PlatformEnv, resolve_with};

    fn unix_env() -> PlatformEnv {
        PlatformEnv {
            platform: Platform::Unix,
            home: Some(PathBuf::from("/home/u")),
            local_app_data: Some(PathBuf::from("/home/u/.local/share")),
            rsia_home: None,
        }
    }

    fn windows_env() -> PlatformEnv {
        PlatformEnv {
            platform: Platform::Windows,
            home: Some(PathBuf::from("C:/Users/u")),
            local_app_data: Some(PathBuf::from("C:/Users/u/AppData/Local")),
            rsia_home: None,
        }
    }

    fn root(overrides: &Overrides, env: &PlatformEnv) -> PathBuf {
        resolve_with(overrides, env).unwrap().root
    }

    #[test]
    fn ac1_unix_default_root_is_dot_rsia_under_home() {
        let paths = resolve_with(&Overrides::default(), &unix_env()).unwrap();
        assert_eq!(paths.root, PathBuf::from("/home/u/.rsia"));
        assert_eq!(paths.db, PathBuf::from("/home/u/.rsia/rsia.db"));
        assert_eq!(paths.lock, PathBuf::from("/home/u/.rsia/daemon.lock"));
        assert_eq!(paths.socket, PathBuf::from("/home/u/.rsia/run/rsia.sock"));
        assert_eq!(paths.sessions, PathBuf::from("/home/u/.rsia/sessions"));
        assert_eq!(paths.blobs, PathBuf::from("/home/u/.rsia/blobs"));
        assert_eq!(paths.snapshots, PathBuf::from("/home/u/.rsia/snapshots"));
        assert_eq!(paths.workspaces, PathBuf::from("/home/u/.rsia/workspaces"));
        assert_eq!(paths.presets, PathBuf::from("/home/u/.rsia/presets"));
        assert_eq!(paths.skills, PathBuf::from("/home/u/.rsia/skills"));
        assert_eq!(paths.cache, PathBuf::from("/home/u/.rsia/cache"));
        assert_eq!(paths.tmp, PathBuf::from("/home/u/.rsia/tmp"));
        assert_eq!(paths.run, PathBuf::from("/home/u/.rsia/run"));
        assert_eq!(paths.state, PathBuf::from("/home/u/.rsia/state"));
        assert_eq!(paths.cron, PathBuf::from("/home/u/.rsia/cron"));
        assert_eq!(paths.runtime, PathBuf::from("/home/u/.rsia/runtime"));
        assert_eq!(paths.logs, PathBuf::from("/home/u/.rsia/logs"));
        assert_eq!(paths.backups, PathBuf::from("/home/u/.rsia/backups"));
        assert_eq!(paths.quarantine, PathBuf::from("/home/u/.rsia/quarantine"));
        assert_eq!(paths.modules, PathBuf::from("/home/u/.rsia/modules"));
        assert_eq!(paths.lab, PathBuf::from("/home/u/.rsia/lab"));
        assert_eq!(paths.directories().len(), 18);
        assert_eq!(paths.directories()[0], Path::new("/home/u/.rsia"));
    }

    #[test]
    fn ac1_windows_default_root_is_local_app_data() {
        let paths = resolve_with(&Overrides::default(), &windows_env()).unwrap();
        assert_eq!(paths.root, PathBuf::from("C:/Users/u/AppData/Local/rsia"));
        assert_eq!(
            paths.socket,
            PathBuf::from("C:/Users/u/AppData/Local/rsia/run/rsia.sock")
        );
    }

    #[test]
    fn missing_base_directory_is_an_error() {
        let env = PlatformEnv {
            platform: Platform::Unix,
            home: None,
            ..unix_env()
        };
        assert_eq!(
            resolve_with(&Overrides::default(), &env).unwrap_err(),
            LayoutError::NoBaseDirectory
        );
        let env = PlatformEnv {
            platform: Platform::Windows,
            local_app_data: None,
            ..windows_env()
        };
        assert_eq!(
            resolve_with(&Overrides::default(), &env).unwrap_err(),
            LayoutError::NoBaseDirectory
        );
    }

    #[test]
    fn ac2_root_override_beats_rsia_home() {
        let env = PlatformEnv {
            rsia_home: Some(PathBuf::from("/env/rsia")),
            ..unix_env()
        };
        let overrides = Overrides {
            root: Some(PathBuf::from("/cli/root")),
            socket: None,
        };
        assert_eq!(root(&overrides, &env), PathBuf::from("/cli/root"));
    }

    #[test]
    fn ac2_rsia_home_is_used_without_an_override() {
        let env = PlatformEnv {
            rsia_home: Some(PathBuf::from("/env/rsia")),
            ..unix_env()
        };
        assert_eq!(
            root(&Overrides::default(), &env),
            PathBuf::from("/env/rsia")
        );
    }

    #[test]
    fn socket_override_replaces_the_default() {
        let overrides = Overrides {
            root: None,
            socket: Some(PathBuf::from("/tmp/s.sock")),
        };
        let paths = resolve_with(&overrides, &unix_env()).unwrap();
        assert_eq!(paths.socket, PathBuf::from("/tmp/s.sock"));
        assert_eq!(paths.run, PathBuf::from("/home/u/.rsia/run"));
    }

    #[test]
    fn ac5_relative_root_is_rejected() {
        let overrides = Overrides {
            root: Some(PathBuf::from("data/rsia")),
            socket: None,
        };
        let error = resolve_with(&overrides, &unix_env()).unwrap_err();
        assert_eq!(
            error,
            LayoutError::RelativePath {
                path: PathBuf::from("data/rsia")
            }
        );
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn ac5_empty_root_is_rejected() {
        let overrides = Overrides {
            root: Some(PathBuf::new()),
            socket: None,
        };
        let error = resolve_with(&overrides, &unix_env()).unwrap_err();
        assert_eq!(
            error,
            LayoutError::RelativePath {
                path: PathBuf::new()
            }
        );
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn ac5_parent_dir_is_rejected() {
        let overrides = Overrides {
            root: Some(PathBuf::from("/home/u/../evil")),
            socket: None,
        };
        let error = resolve_with(&overrides, &unix_env()).unwrap_err();
        assert_eq!(
            error,
            LayoutError::ParentEscape {
                path: PathBuf::from("/home/u/../evil")
            }
        );
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn rsia_home_relative_is_rejected() {
        let env = PlatformEnv {
            rsia_home: Some(PathBuf::from("./data")),
            ..unix_env()
        };
        let error = resolve_with(&Overrides::default(), &env).unwrap_err();
        assert_eq!(
            error,
            LayoutError::RelativePath {
                path: PathBuf::from("./data")
            }
        );
    }

    #[test]
    fn relative_socket_override_is_rejected() {
        let overrides = Overrides {
            root: None,
            socket: Some(PathBuf::from("s.sock")),
        };
        let error = resolve_with(&overrides, &unix_env()).unwrap_err();
        assert_eq!(
            error,
            LayoutError::RelativePath {
                path: PathBuf::from("s.sock")
            }
        );
    }

    #[test]
    fn tilde_is_expanded_against_home() {
        let overrides = Overrides {
            root: Some(PathBuf::from("~/data")),
            socket: None,
        };
        assert_eq!(root(&overrides, &unix_env()), PathBuf::from("/home/u/data"));
    }

    #[test]
    fn tilde_without_a_home_is_an_error() {
        let env = PlatformEnv {
            home: None,
            ..unix_env()
        };
        let overrides = Overrides {
            root: Some(PathBuf::from("~/data")),
            socket: None,
        };
        assert_eq!(
            resolve_with(&overrides, &env).unwrap_err(),
            LayoutError::NoBaseDirectory
        );
    }

    #[test]
    fn dot_components_and_double_separators_are_normalized() {
        let overrides = Overrides {
            root: Some(PathBuf::from("/home/u/./data//rsia/")),
            socket: None,
        };
        assert_eq!(
            root(&overrides, &unix_env()),
            PathBuf::from("/home/u/data/rsia")
        );
    }

    #[test]
    fn other_errors_exit_with_one() {
        assert_eq!(LayoutError::NoBaseDirectory.exit_code(), 1);
        assert_eq!(
            LayoutError::LayoutTooNew {
                found: 2,
                supported: 1
            }
            .exit_code(),
            1
        );
    }
}
