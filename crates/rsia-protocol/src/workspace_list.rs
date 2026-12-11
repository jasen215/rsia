//! The strict `workspace_list.json` document.
//!
//! The file is the durable index of local workspaces: an array of entries in
//! display order, plus optional aliases from retired identities to current
//! ones. Every struct rejects unknown fields so a typo fails loudly instead of
//! being silently dropped.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{AgentId, RootMode, Timestamp, WorkspaceId, WorkspaceTrust};

/// The only `workspace_list.json` layout this build reads.
pub const WORKSPACE_LIST_VERSION: u32 = 1;

/// The top-level document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceListFile {
    /// The document layout; must equal [`WORKSPACE_LIST_VERSION`].
    pub version: u32,
    /// A monotonically increasing counter, bumped on every write.
    pub revision: u64,
    /// Workspaces in display order. Never keyed by identity.
    pub workspaces: Vec<WorkspaceEntry>,
    /// Retired identity to current identity, oldest form to newest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases: Option<BTreeMap<String, String>>,
}

impl Default for WorkspaceListFile {
    fn default() -> Self {
        Self {
            version: WORKSPACE_LIST_VERSION,
            revision: 0,
            workspaces: Vec::new(),
            aliases: None,
        }
    }
}

/// One workspace in the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEntry {
    /// The workspace identity.
    pub workspace_id: WorkspaceId,
    /// A human-readable name, unique only by convention.
    pub name: String,
    /// The canonical root that defines the identity.
    pub primary_root: String,
    /// Every root, including the primary one.
    pub roots: Vec<WorkspaceRootRecord>,
    /// The agent new sessions inherit, when one is pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent_id: Option<AgentId>,
    /// Bumped whenever the entry's meaning changes.
    pub generation: u64,
    /// Missing values from older files are fail-closed as `Untrusted`.
    #[serde(default)]
    pub trust: WorkspaceTrust,
    /// When the workspace was created, in Unix milliseconds.
    pub created_at: Timestamp,
}

/// One root inside a [`WorkspaceEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRootRecord {
    /// The root path as recorded; a `realpath` when the file is written.
    pub path: String,
    /// Whether the root is read-only or read-write.
    pub mode: RootMode,
    /// Whether this root is the one named by the entry's `primary_root`.
    pub primary: bool,
}

/// A failure while reading or validating a [`WorkspaceListFile`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceListError {
    /// The file could not be read. A missing file keeps its not-found kind.
    #[error("cannot read workspace list at {}: {detail}", path.display())]
    Io {
        /// The path that was read.
        path: PathBuf,
        /// The underlying I/O kind, so callers do not parse the message.
        kind: std::io::ErrorKind,
        /// The I/O kind and message.
        detail: String,
    },
    /// The file is not a valid document for this version.
    #[error("cannot parse workspace list at {}: {detail}", path.display())]
    Parse {
        /// The path that was read.
        path: PathBuf,
        /// The parser's message.
        detail: String,
    },
    /// The document parsed but breaks an invariant.
    #[error("invalid workspace list: {detail}")]
    Invalid {
        /// Which invariant failed.
        detail: String,
    },
    /// Two entries or roots claim the same identity.
    #[error("workspace list identity conflict: {detail}")]
    IdentityConflict {
        /// The colliding identity.
        detail: String,
    },
}

impl WorkspaceListFile {
    /// Read and validate a document.
    ///
    /// A missing file is an [`WorkspaceListError::Io`] with the not-found
    /// kind preserved in `detail`; callers decide whether missing means an
    /// empty list.
    pub fn read(path: &Path) -> Result<Self, WorkspaceListError> {
        let text = std::fs::read_to_string(path).map_err(|error| WorkspaceListError::Io {
            path: path.to_path_buf(),
            kind: error.kind(),
            detail: format!("{:?}: {error}", error.kind()),
        })?;
        let mut value: serde_json::Value =
            serde_json::from_str(&text).map_err(|error| WorkspaceListError::Parse {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?;
        // Old ULID/`ws_` identities and ephemeral `e_` entries are not user
        // ids. Drop just those entries; everything else in the document still
        // has to parse and validate.
        if let Some(entries) = value
            .get_mut("workspaces")
            .and_then(serde_json::Value::as_array_mut)
        {
            entries.retain(|entry| {
                entry
                    .get("workspace_id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| WorkspaceId::parse_user(text).is_ok())
            });
            for entry in entries {
                let Some(object) = entry.as_object_mut() else {
                    continue;
                };
                let invalid = object
                    .get("default_agent_id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| AgentId::parse(text).is_err());
                if invalid {
                    object.remove("default_agent_id");
                }
            }
        }
        let file: Self =
            serde_json::from_value(value).map_err(|error| WorkspaceListError::Parse {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?;
        file.validate()?;
        Ok(file)
    }

    /// Check every structural invariant the document must satisfy.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceListError::Invalid`] for a wrong version, a
    /// malformed primary root, or a missing primary root record. Returns
    /// [`WorkspaceListError::IdentityConflict`] when two entries share an
    /// identity or two roots normalize to the same path.
    pub fn validate(&self) -> Result<(), WorkspaceListError> {
        if self.version != WORKSPACE_LIST_VERSION {
            return Err(WorkspaceListError::Invalid {
                detail: format!(
                    "version must be {WORKSPACE_LIST_VERSION}, found {}",
                    self.version
                ),
            });
        }

        let mut identities = HashSet::new();
        let mut roots = HashSet::new();
        for (index, entry) in self.workspaces.iter().enumerate() {
            let id = entry.workspace_id.clone();
            if id.is_ephemeral() {
                return Err(WorkspaceListError::Invalid {
                    detail: format!("ephemeral workspace id {id} cannot be listed"),
                });
            }
            if !identities.insert(id.clone()) {
                return Err(WorkspaceListError::IdentityConflict {
                    detail: format!("duplicate workspace id {id} at index {index}"),
                });
            }

            validate_primary_root(&entry.primary_root)?;
            let mut primary_count = 0usize;
            for root in &entry.roots {
                if root.primary {
                    primary_count += 1;
                    if root.path != entry.primary_root {
                        return Err(WorkspaceListError::Invalid {
                            detail: format!(
                                "workspace {id} primary root {} does not match primary_root {}",
                                root.path, entry.primary_root
                            ),
                        });
                    }
                }
                if !roots.insert(normalize_root(&root.path)) {
                    return Err(WorkspaceListError::IdentityConflict {
                        detail: format!("duplicate root {} in workspace {id}", root.path),
                    });
                }
            }

            if primary_count != 1 {
                return Err(WorkspaceListError::Invalid {
                    detail: format!(
                        "workspace {id} has {primary_count} primary roots, expected exactly one"
                    ),
                });
            }
        }

        Ok(())
    }

    /// The entry with this identity, if the document holds it.
    pub fn find(&self, id: &WorkspaceId) -> Option<&WorkspaceEntry> {
        self.workspaces
            .iter()
            .find(|entry| &entry.workspace_id == id)
    }

    /// Follow aliases from a retired identity to the current one.
    ///
    /// Returns the input unchanged when it is not an alias or when a link in
    /// the chain does not parse as a [`WorkspaceId`]. A cycle stops at the
    /// last distinct identity.
    pub fn resolve_alias(&self, id: WorkspaceId) -> WorkspaceId {
        let Some(aliases) = self.aliases.as_ref() else {
            return id;
        };
        let mut current = id;
        let mut seen = HashSet::new();
        // One hop per alias is enough to reach a fixed point; the bound stops
        // a self-referential or cyclic map without trusting the file.
        for _ in 0..=aliases.len() {
            if !seen.insert(current.clone()) {
                break;
            }
            let Some(target) = aliases.get(&current.to_string()) else {
                break;
            };
            let Ok(next) = WorkspaceId::parse(target) else {
                break;
            };
            current = next;
        }
        current
    }

    /// The revision the next write should carry.
    pub fn next_revision(&self) -> u64 {
        self.revision.saturating_add(1)
    }
}

fn validate_primary_root(path: &str) -> Result<(), WorkspaceListError> {
    let parsed = Path::new(path);
    if !parsed.is_absolute() {
        return Err(WorkspaceListError::Invalid {
            detail: format!("primary_root {path} is not absolute"),
        });
    }
    if parsed
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(WorkspaceListError::Invalid {
            detail: format!("primary_root {path} contains a parent component"),
        });
    }
    // A filesystem root such as `/` or `C:\` legitimately ends in a
    // separator; every other path must not.
    if parsed.parent().is_some() && (path.ends_with('/') || path.ends_with('\\')) {
        return Err(WorkspaceListError::Invalid {
            detail: format!("primary_root {path} has a trailing separator"),
        });
    }
    Ok(())
}

/// Fold case on the platforms whose filesystems do, and drop trailing
/// separators so `/a/b` and `/a/b/` collide.
fn normalize_root(path: &str) -> String {
    let trimmed = path.trim_end_matches(['/', '\\']);
    let trimmed = if trimmed.is_empty() { path } else { trimmed };
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        trimmed.to_lowercase()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::WorkspaceTrust;

    fn entry(id: &str, root: &str, name: &str, generation: u64) -> WorkspaceEntry {
        WorkspaceEntry {
            workspace_id: WorkspaceId::parse(id).expect("test id is valid"),
            name: name.into(),
            primary_root: root.into(),
            roots: vec![WorkspaceRootRecord {
                path: root.into(),
                mode: RootMode::Rw,
                primary: true,
            }],
            default_agent_id: None,
            generation,
            created_at: Timestamp::from_millis(0),
            trust: WorkspaceTrust::Untrusted,
        }
    }

    #[test]
    fn a_round_trip_keeps_array_order_and_omits_aliases() {
        let file = WorkspaceListFile {
            version: 1,
            revision: 7,
            workspaces: vec![entry("workspace-a", "/Users/me/rsia", "rsia", 3)],
            aliases: None,
        };
        let text = serde_json::to_string(&file).unwrap();
        assert!(!text.contains("aliases"));
        assert_eq!(
            serde_json::from_str::<WorkspaceListFile>(&text).unwrap(),
            file
        );
    }

    #[test]
    fn unknown_fields_and_missing_revision_are_rejected() {
        let bad = r#"{"version":1,"workspaces":[],"extra":true}"#;
        assert!(serde_json::from_str::<WorkspaceListFile>(bad).is_err());
        let bad = r#"{"version":1,"revision":0,"workspaces":[{"workspace_id":"workspace-a","name":"x","primary_root":"/x","roots":[],"generation":1,"created_at":0,"kind":"code"}]}"#;
        assert!(serde_json::from_str::<WorkspaceListFile>(bad).is_err());
    }

    #[test]
    fn validation_rejects_bad_roots_and_duplicate_identities() {
        let file = WorkspaceListFile {
            workspaces: vec![entry("workspace-a", "/Users/me/rsia", "rsia", 1)],
            ..Default::default()
        };
        assert!(file.validate().is_ok());

        let mut relative = file.clone();
        relative.workspaces[0].primary_root = "rsia".into();
        assert!(matches!(
            relative.validate(),
            Err(WorkspaceListError::Invalid { .. })
        ));

        let mut dotted = file.clone();
        dotted.workspaces[0].primary_root = "/Users/me/../me/rsia".into();
        assert!(matches!(
            dotted.validate(),
            Err(WorkspaceListError::Invalid { .. })
        ));

        let mut duplicate = file.clone();
        duplicate
            .workspaces
            .push(entry("workspace-a", "/Users/me/other", "other", 1));
        assert!(matches!(
            duplicate.validate(),
            Err(WorkspaceListError::IdentityConflict { .. })
        ));

        let mut same_root = file.clone();
        same_root
            .workspaces
            .push(entry("workspace-b", "/Users/me/rsia", "again", 1));
        assert!(matches!(
            same_root.validate(),
            Err(WorkspaceListError::IdentityConflict { .. })
        ));
    }

    #[test]
    fn exactly_one_primary_root_is_required() {
        let mut one = entry("workspace-a", "/Users/me/rsia", "rsia", 1);
        one.roots[0].primary = false;
        let file = WorkspaceListFile {
            workspaces: vec![one],
            ..Default::default()
        };
        assert!(matches!(
            file.validate(),
            Err(WorkspaceListError::Invalid { .. })
        ));
    }

    #[test]
    fn aliases_resolve_old_to_new() {
        let file = WorkspaceListFile {
            aliases: Some(BTreeMap::from([("old-id".into(), "new-id".into())])),
            ..Default::default()
        };
        let old = WorkspaceId::parse("old-id").unwrap();
        assert_eq!(file.resolve_alias(old).to_string(), "new-id");
        assert_eq!(file.next_revision(), 1);
    }

    fn write_temp(text: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-workspace-list-{}-{unique}.json",
            std::process::id()
        ));
        std::fs::write(&path, text).unwrap();
        path
    }

    fn entry_json(id: &str, root: &str) -> String {
        format!(
            r#"{{"workspace_id":"{id}","name":"{id}","primary_root":"{root}","roots":[{{"path":"{root}","mode":"rw","primary":true}}],"generation":1,"created_at":0}}"#
        )
    }

    #[test]
    fn read_drops_legacy_and_ephemeral_ids_and_keeps_the_rest() {
        let kept = entry_json("kept", "/kept").replace(
            "{\"workspace_id\"",
            "{\"default_agent_id\":\"01JCE7Y8Z6QK4M2N8V3T5B9X20\",\"workspace_id\"",
        );
        let text = format!(
            r#"{{"version":1,"revision":2,"workspaces":[{},{},{}]}}"#,
            entry_json("01JCE7Y8Z6QK4M2N8V3T5B9X20", "/legacy"),
            entry_json("e_0123456789abcdef", "/ephemeral"),
            kept,
        );
        let path = write_temp(&text);
        let file = WorkspaceListFile::read(&path).expect("read");
        std::fs::remove_file(path).expect("cleanup");
        assert_eq!(file.workspaces.len(), 1);
        assert_eq!(file.workspaces[0].workspace_id.as_str(), "kept");
        assert!(file.workspaces[0].default_agent_id.is_none());
        assert_eq!(file.revision, 2);
    }

    #[test]
    fn validation_rejects_an_ephemeral_entry() {
        let file = WorkspaceListFile {
            workspaces: vec![WorkspaceEntry {
                workspace_id: WorkspaceId::ephemeral("/tmp/proj"),
                ..entry("kept", "/tmp/proj", "kept", 1)
            }],
            ..Default::default()
        };
        assert!(matches!(
            file.validate(),
            Err(WorkspaceListError::Invalid { .. })
        ));
    }

    #[test]
    fn workspace_trust_spells_its_two_values() {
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
        assert_eq!(WorkspaceTrust::Trusted.as_str(), "trusted");
        assert_eq!(WorkspaceTrust::Untrusted.as_str(), "untrusted");
        assert_eq!(
            WorkspaceTrust::Trusted.opposite(),
            WorkspaceTrust::Untrusted
        );
        assert_eq!(
            WorkspaceTrust::Untrusted.opposite(),
            WorkspaceTrust::Trusted
        );
    }

    #[test]
    fn an_entry_without_a_trust_field_reads_untrusted() {
        let path = write_temp(&format!(
            r#"{{"version":1,"revision":0,"workspaces":[{}]}}"#,
            entry_json("kept", "/kept")
        ));
        let file = WorkspaceListFile::read(&path).expect("read");
        std::fs::remove_file(path).expect("cleanup");
        assert_eq!(file.workspaces[0].trust, WorkspaceTrust::Untrusted);
    }

    #[test]
    fn trust_is_always_serialized_even_when_untrusted() {
        let file = WorkspaceListFile {
            workspaces: vec![entry("kept", "/kept", "kept", 1)],
            ..Default::default()
        };
        let text = serde_json::to_string(&file).expect("serialize");
        assert!(text.contains(r#""trust":"untrusted""#), "{text}");
        assert_eq!(
            serde_json::from_str::<WorkspaceListFile>(&text).expect("round trip"),
            file
        );
    }

    #[test]
    fn an_unknown_trust_value_fails_the_file_parse() {
        let path = write_temp(&format!(
            r#"{{"version":1,"revision":0,"workspaces":[{}]}}"#,
            entry_json("kept", "/kept")
                .replace(r#""generation""#, r#""trust":"maybe","generation""#)
        ));
        assert!(matches!(
            WorkspaceListFile::read(&path),
            Err(WorkspaceListError::Parse { .. })
        ));
        std::fs::remove_file(path).expect("cleanup");
    }
}
