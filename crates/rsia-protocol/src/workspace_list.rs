//! The strict v2 `workspace_list.json` display document.
//!
//! Display bookmarks are not workspace identities, permissions, trust, or
//! Agent bindings. Those facts live in their own stores.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{RootMode, Timestamp, WorkspaceId};

/// The only `workspace_list.json` layout this build reads.
pub const WORKSPACE_LIST_VERSION: u32 = 2;

/// A display list in UI order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceListFile {
    pub version: u32,
    pub revision: u64,
    pub workspaces: Vec<WorkspaceEntry>,
}

impl Default for WorkspaceListFile {
    fn default() -> Self {
        Self {
            version: WORKSPACE_LIST_VERSION,
            revision: 0,
            workspaces: Vec::new(),
        }
    }
}

/// One display bookmark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEntry {
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub path: String,
    pub added_at: Timestamp,
}

/// Retained for internal generation projection conversions only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRootRecord {
    pub path: String,
    pub mode: RootMode,
    pub primary: bool,
}

/// A failure while reading or validating a display document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceListError {
    #[error("cannot read workspace list at {}: {detail}", path.display())]
    Io {
        path: PathBuf,
        kind: std::io::ErrorKind,
        detail: String,
    },
    #[error("cannot parse workspace list at {}: {detail}", path.display())]
    Parse { path: PathBuf, detail: String },
    #[error("invalid workspace list: {detail}")]
    Invalid { detail: String },
    #[error("workspace list identity conflict: {detail}")]
    IdentityConflict { detail: String },
}

impl WorkspaceListFile {
    /// Read a complete v2 document without discarding unknown fields or IDs.
    ///
    /// # Errors
    /// Returns a read, parse, validation, or identity conflict error.
    pub fn read(path: &Path) -> Result<Self, WorkspaceListError> {
        let text = std::fs::read_to_string(path).map_err(|error| WorkspaceListError::Io {
            path: path.to_path_buf(),
            kind: error.kind(),
            detail: format!("{:?}: {error}", error.kind()),
        })?;
        let file: Self =
            serde_json::from_str(&text).map_err(|error| WorkspaceListError::Parse {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?;
        file.validate()?;
        Ok(file)
    }

    /// Validate display-only fields and uniqueness.
    ///
    /// # Errors
    ///
    /// Rejects wrong versions, invalid paths, duplicate IDs, and duplicate paths.
    pub fn validate(&self) -> Result<(), WorkspaceListError> {
        if self.version != WORKSPACE_LIST_VERSION {
            return Err(WorkspaceListError::Invalid {
                detail: format!(
                    "version must be {WORKSPACE_LIST_VERSION}, found {}",
                    self.version
                ),
            });
        }
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        for entry in &self.workspaces {
            if !ids.insert(&entry.workspace_id) {
                return Err(WorkspaceListError::IdentityConflict {
                    detail: format!("duplicate workspace id {}", entry.workspace_id),
                });
            }
            validate_path(&entry.path)?;
            let normalized = entry.path.trim_end_matches(['/', '\\']);
            let key = if cfg!(any(target_os = "macos", target_os = "windows")) {
                normalized.to_lowercase()
            } else {
                normalized.to_owned()
            };
            if !paths.insert(key) {
                return Err(WorkspaceListError::IdentityConflict {
                    detail: format!("duplicate workspace path {}", entry.path),
                });
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn find(&self, id: &WorkspaceId) -> Option<&WorkspaceEntry> {
        self.workspaces
            .iter()
            .find(|entry| &entry.workspace_id == id)
    }

    #[must_use]
    pub fn next_revision(&self) -> u64 {
        self.revision.saturating_add(1)
    }
}

fn validate_path(path: &str) -> Result<(), WorkspaceListError> {
    let parsed = Path::new(path);
    if !parsed.is_absolute()
        || parsed.components().any(|part| part == Component::ParentDir)
        || (parsed.parent().is_some() && (path.ends_with('/') || path.ends_with('\\')))
    {
        return Err(WorkspaceListError::Invalid {
            detail: format!("invalid absolute display path {path}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkspaceTrust;

    fn write_temp(text: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "rsia-workspace-list-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn v2_contains_only_display_fields() {
        let path = write_temp(
            r#"{"version":2,"revision":1,"workspaces":[{"workspace_id":"e_0123456789abcdef","name":"kept","path":"/tmp/kept","added_at":7}]}"#,
        );
        let file = WorkspaceListFile::read(&path).expect("v2 display list");
        std::fs::remove_file(path).expect("cleanup");
        assert_eq!(file.version, 2);
        assert_eq!(file.revision, 1);
        assert_eq!(
            file.workspaces[0].workspace_id.as_str(),
            "e_0123456789abcdef"
        );
        assert_eq!(file.workspaces[0].path, "/tmp/kept");
        assert_eq!(file.workspaces[0].added_at, Timestamp::from_millis(7));
        let value = serde_json::to_value(file).unwrap();
        let mut keys = value["workspaces"][0]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>();
        keys.sort();
        assert_eq!(keys, ["added_at", "name", "path", "workspace_id"]);
    }

    #[test]
    fn permission_and_binding_fields_are_rejected() {
        for extra in [
            "\"trust\":\"trusted\"",
            "\"roots\":[]",
            "\"generation\":1",
            "\"default_agent_id\":null",
            "\"aliases\":{}",
        ] {
            let top = extra.starts_with("\"aliases\"");
            let text = if top {
                format!(r#"{{"version":2,"revision":1,"workspaces":[],{extra}}}"#)
            } else {
                format!(
                    r#"{{"version":2,"revision":1,"workspaces":[{{"workspace_id":"kept","name":"kept","path":"/tmp/kept","added_at":7,{extra}}}]}}"#
                )
            };
            assert!(
                serde_json::from_str::<WorkspaceListFile>(&text).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn trust_values_remain_strict() {
        assert_eq!(
            WorkspaceTrust::parse("trusted"),
            Some(WorkspaceTrust::Trusted)
        );
        assert_eq!(
            WorkspaceTrust::parse("untrusted"),
            Some(WorkspaceTrust::Untrusted)
        );
        assert_eq!(WorkspaceTrust::parse("yes"), None);
        assert_eq!(WorkspaceTrust::default(), WorkspaceTrust::Untrusted);
    }

    #[test]
    fn duplicate_ids_and_paths_are_conflicts() {
        let file = WorkspaceListFile {
            revision: 1,
            workspaces: vec![
                WorkspaceEntry {
                    workspace_id: WorkspaceId::parse("a").unwrap(),
                    name: "a".into(),
                    path: "/tmp/a".into(),
                    added_at: Timestamp::from_millis(1),
                },
                WorkspaceEntry {
                    workspace_id: WorkspaceId::parse("a").unwrap(),
                    name: "b".into(),
                    path: "/tmp/b".into(),
                    added_at: Timestamp::from_millis(2),
                },
            ],
            ..Default::default()
        };
        assert!(matches!(
            file.validate(),
            Err(WorkspaceListError::IdentityConflict { .. })
        ));
    }
}
