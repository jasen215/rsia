//! Default socket path, mirroring p19's resolution order without touching disk.

use std::path::{Component, Path, PathBuf};

use crate::ClientError;

/// The default socket path for this process.
pub fn default_socket_path() -> Result<PathBuf, ClientError> {
    resolve(&PathEnv::from_process())
}

/// The environment values path resolution reads.
pub(crate) struct PathEnv {
    pub rsia_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub windows: bool,
}

impl PathEnv {
    pub(crate) fn from_process() -> Self {
        let read = |key: &str| {
            std::env::var_os(key)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            rsia_home: read("RSIA_HOME"),
            home: read("HOME"),
            local_app_data: read("LOCALAPPDATA"),
            windows: cfg!(windows),
        }
    }
}

pub(crate) fn resolve(env: &PathEnv) -> Result<PathBuf, ClientError> {
    Ok(resolve_root(env)?.join("run").join("rsia.sock"))
}

/// The default data root, before any subdirectory is appended.
pub fn default_data_root() -> Result<PathBuf, ClientError> {
    resolve_root(&PathEnv::from_process())
}

pub(crate) fn resolve_root(env: &PathEnv) -> Result<PathBuf, ClientError> {
    let raw_root = if let Some(root) = &env.rsia_home {
        root.clone()
    } else if env.windows {
        env.local_app_data
            .clone()
            .ok_or_else(|| ClientError::PathUnavailable {
                reason: "LOCALAPPDATA is not set".to_string(),
            })?
            .join("rsia")
    } else {
        env.home
            .clone()
            .ok_or_else(|| ClientError::PathUnavailable {
                reason: "HOME is not set".to_string(),
            })?
            .join(".rsia")
    };
    normalize(&raw_root, env)
}

/// Expand `~`, require an absolute path, and drop `.` and empty components,
/// matching p19's normalization so the client and daemon agree on one root.
fn normalize(raw: &Path, env: &PathEnv) -> Result<PathBuf, ClientError> {
    let expanded = match raw.strip_prefix("~") {
        Ok(rest) => env
            .home
            .as_ref()
            .ok_or_else(|| ClientError::PathUnavailable {
                reason: "HOME is not set".to_string(),
            })?
            .join(rest),
        Err(_) => raw.to_path_buf(),
    };
    if !expanded.is_absolute() {
        return Err(ClientError::PathUnavailable {
            reason: format!("path must be absolute: {}", raw.display()),
        });
    }
    let mut normalized = PathBuf::new();
    for component in expanded.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ClientError::PathUnavailable {
                    reason: format!("path must not contain '..': {}", raw.display()),
                });
            }
            other => normalized.push(other),
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn unix(rsia_home: Option<&str>, home: Option<&str>) -> PathEnv {
        PathEnv {
            rsia_home: rsia_home.map(PathBuf::from),
            home: home.map(PathBuf::from),
            local_app_data: None,
            windows: false,
        }
    }

    #[test]
    fn the_default_socket_is_under_the_default_data_root() {
        let env = unix(Some("/srv/rsia"), Some("/home/u"));
        assert_eq!(resolve_root(&env).unwrap(), PathBuf::from("/srv/rsia"));
        assert_eq!(
            resolve(&env).unwrap(),
            PathBuf::from("/srv/rsia/run/rsia.sock")
        );
    }

    #[test]
    fn rsia_home_wins_on_unix() {
        let env = unix(Some("/srv/rsia"), Some("/home/u"));
        assert_eq!(
            resolve(&env).unwrap(),
            PathBuf::from("/srv/rsia/run/rsia.sock")
        );
    }

    #[test]
    fn unix_default_is_home_dot_rsia() {
        assert_eq!(
            resolve(&unix(None, Some("/home/u"))).unwrap(),
            PathBuf::from("/home/u/.rsia/run/rsia.sock")
        );
    }

    #[test]
    fn windows_default_is_local_app_data() {
        let env = PathEnv {
            rsia_home: None,
            home: Some("/home/u".into()),
            local_app_data: Some("/win/appdata".into()),
            windows: true,
        };
        assert_eq!(
            resolve(&env).unwrap(),
            PathBuf::from("/win/appdata/rsia/run/rsia.sock")
        );
    }

    #[test]
    fn missing_base_directory_is_path_unavailable() {
        for env in [
            unix(None, None),
            PathEnv {
                rsia_home: None,
                home: None,
                local_app_data: None,
                windows: true,
            },
            unix(Some(""), None),
        ] {
            assert!(matches!(
                resolve(&env),
                Err(crate::ClientError::PathUnavailable { .. })
            ));
        }
    }

    #[test]
    fn a_leading_tilde_expands_against_home() {
        let env = unix(Some("~/data"), Some("/home/u"));
        assert_eq!(
            resolve(&env).unwrap(),
            PathBuf::from("/home/u/data/run/rsia.sock")
        );
    }

    #[test]
    fn relative_and_parent_paths_are_rejected() {
        for raw in ["relative/dir", "./here", "/srv/../escape"] {
            assert!(
                matches!(
                    resolve(&unix(Some(raw), Some("/home/u"))),
                    Err(crate::ClientError::PathUnavailable { .. })
                ),
                "{raw} must be rejected"
            );
        }
    }

    #[test]
    fn dot_components_are_dropped() {
        let env = unix(Some("/srv/./rsia"), Some("/home/u"));
        assert_eq!(
            resolve(&env).unwrap(),
            PathBuf::from("/srv/rsia/run/rsia.sock")
        );
    }
}
